import hashlib
import json
import time
from datetime import datetime, timedelta
from typing import Optional, List

import redis
from celery import group, chord
from celery.utils.log import get_task_logger
from sqlalchemy import (
    func,
    insert as sqlalchemy_insert,
    literal,
    or_,
    and_,
)
from sqlalchemy.dialects.postgresql import JSONB

from faraday.server.config import faraday_server
from faraday.server.extensions import celery
from faraday.server.models import (
    db,
    Workspace,
    Command,
    CommandObject,
    Service,
    Host,
    Pipeline,
    VulnerabilityGeneric,
    VulnerabilityWeb,
    Vulnerability,
)
from faraday.server.utils.workflows import _process_entry
from faraday.server.debouncer import (
    _app_ctx,
    debounce_workspace_update,
    debounce_workspace_vulns_count_update,
    debounce_workspace_host_count,
    debounce_workspace_service_count,
    get_redis_client,
    update_workspace_vulns_count,
    update_workspace_host_count,
    update_workspace_service_count,
    update_workspace_update_date,
)

logger = get_task_logger(__name__)

IMPORT_INCOMPLETE_WARNING = ("Some assets or vulnerabilities could not be imported. "
                             "Check the server logs for details.")
# Import tasks are delivered again if the worker, or its child process, dies while running
# them. A task that exhausts the memory would otherwise kill the worker forever.
MAX_IMPORT_ATTEMPTS = 3
IMPORT_ATTEMPTS_TTL = 60 * 60 * 24


def mark_import_incomplete(command_id):
    db.session.query(Command).filter(Command.id == command_id).update(
        {Command.warnings: IMPORT_INCOMPLETE_WARNING}, synchronize_session=False
    )
    db.session.commit()


def import_attempts_key(task_name, command_id, hosts):
    # Built from the content of the message, which is the same when it is delivered again.
    # self.request can't be used: flask_celery leaves it empty inside the task.
    digest = hashlib.sha256()
    # Encoded in chunks to not hold a second copy of a huge host in memory
    for chunk in json.JSONEncoder(sort_keys=True, default=str).iterencode(hosts):
        digest.update(chunk.encode())
    return f"{faraday_server.celery_queue_prefix or ''}import_attempts:{task_name}:{command_id}:{digest.hexdigest()}"


def count_import_attempt(key):
    """Count one more attempt to run an import task. False when it has to give up."""
    client = get_redis_client()
    attempts = client.incr(key)
    client.expire(key, IMPORT_ATTEMPTS_TTL)
    return attempts <= MAX_IMPORT_ATTEMPTS


FINALIZE_MAX_POLLS = 360  # ~1h at the 10s poll interval; cap so a lost task can't poll forever


def finalize_report(command_id=None, workspace_id=None, attempt=0):
    # Runs once per command via the debouncer, after all import batches have actually finished.
    # Holds everything that must happen exactly once: end_date, workspace count refresh,
    # and pipeline/workflow processing over the command's full object set.
    from faraday.server.app import get_app, get_debouncer  # pylint: disable=import-outside-toplevel
    app = get_app()
    with _app_ctx(app):
        command = db.session.query(Command).filter(Command.id == command_id).first()
        if not command:
            logger.error("Finalize: command id %s was not found", command_id)
            return

        # Only finalize once every batch chord of this command has completed. Each batch's chord id
        # is recorded in command.tasks; AsyncResult.ready() is True on SUCCESS or FAILURE, so a
        # failed/errored batch won't block forever. While any are pending, re-debounce and poll.
        pending = [tid for tid in (command.tasks or []) if not celery.AsyncResult(tid).ready()]
        if pending and attempt < FINALIZE_MAX_POLLS:
            logger.info("Finalize deferred: %s batch task(s) pending for command %s (attempt %s)",
                        len(pending), command_id, attempt)
            get_debouncer().debounce(
                finalize_report,
                {"command_id": command_id, "workspace_id": workspace_id, "attempt": attempt + 1},
                key_suffix=f"cmd_id:{command_id}",
            )
            return
        if pending:
            logger.warning("Finalize: giving up on %s pending task(s) for command %s after %s polls",
                           len(pending), command_id, attempt)

        workspace = db.session.query(Workspace).filter(Workspace.id == workspace_id).first()
        if workspace and workspace.name:
            debounce_workspace_update(workspace.name, workspace_id=workspace.id)

        no_debounce = command.import_source == "report"
        update_host_stats.delay([], [], workspace_id=workspace_id, no_debounce=no_debounce, command_id=command_id)

        # Apply Workflow
        pipeline = [pipeline for pipeline in command.workspace.pipelines if pipeline.enabled]
        if pipeline:
            vuln_object_ids = [command_object.object_id for command_object in command.command_objects if command_object.object_type == "vulnerability"]
            vuln_web_object_ids = [command_object.object_id for command_object in command.command_objects if command_object.object_type == "vulnerability_web"]
            host_object_ids = [command_object.object_id for command_object in command.command_objects if command_object.object_type == "host"]

            # Process vulns
            if vuln_object_ids:
                workflow_task.delay("vulnerability", vuln_object_ids, command.workspace.id, update_hosts=False)

            # Process vulns web
            if vuln_web_object_ids:
                workflow_task.delay("vulnerability_web", vuln_web_object_ids, command.workspace.id, update_hosts=False)

            # Process hosts
            if host_object_ids:
                workflow_task.delay("host", host_object_ids, command.workspace.id, update_hosts=False)


@celery.task
def on_success_process_report_task(results, command_id=None):
    command = db.session.query(Command).filter(Command.id == command_id).first()
    if not command:
        logger.error("File imported but command id %s was not found", command_id)
        return
    workspace = db.session.query(Workspace).filter(Workspace.id == command.workspace_id).first()

    # Per-batch: per-host vulnerability stats must run for every batch.
    for result in results:
        # A redelivered task finds the vulns it had already created and counts them as updated
        # A failed batch may have stored its vulns before failing
        if result.get('created') or result.get('updated') or result.get('vulns_failed'):
            calc_vulnerability_stats.delay(result['host_id'])

    # Debounce the finalization so it runs once per command after all batches settle.
    # This collapses multi-batch repetition and worker-death (acks_late) redelivery into
    # a single finalization. Keyed per command so concurrent same-workspace imports don't collide.
    from faraday.server.app import get_debouncer  # pylint: disable=import-outside-toplevel
    get_debouncer().debounce(
        finalize_report,
        {"command_id": command_id, "workspace_id": workspace.id},
        key_suffix=f"cmd_id:{command_id}",
    )


@celery.task()
def on_chord_error(request, exc, *args, **kwargs):
    command_id = kwargs.get("command_id", None)
    if command_id:
        logger.error("File for command id %s imported with errors", command_id)
        command = db.session.query(Command).filter(Command.id == command_id).first()
        command.end_date = datetime.utcnow()
        db.session.commit()
        mark_import_incomplete(command_id)
    logger.error(f'Task {request.id} raised error: {exc}')


@celery.task(acks_late=True, reject_on_worker_lost=True)
def process_report_task(workspace_id: int, command: dict, hosts):
    attempts_key = import_attempts_key('report', command['id'], hosts)
    if not count_import_attempt(attempts_key):
        logger.error("Giving up on importing %s hosts of command %s after %s attempts",
                     len(hosts), command['id'], MAX_IMPORT_ATTEMPTS)
        mark_import_incomplete(command['id'])
        db.session.query(Command).filter(Command.id == command['id']).update(
            {Command.end_date: datetime.utcnow()}, synchronize_session=False
        )
        db.session.commit()
        return None

    callback_kwargs = {'command_id': command['id']}
    callback = on_success_process_report_task.subtask(kwargs=callback_kwargs).on_error(on_chord_error.subtask(kwargs={'command_id': command['id']}))
    g = [create_host_task.s(workspace_id, command, host) for host in hosts]
    logger.info("Task to execute %s", len(g))
    group_of_tasks = group(g)
    ret = chord(group_of_tasks)(callback)

    if ret.id:
        #  We save the task id to check the status later through the command's API
        db.session.query(Command).filter(Command.id == command['id']).update(
            {
                Command.tasks: func.coalesce(
                    func.cast(Command.tasks, JSONB),
                    func.cast('[]', JSONB)
                ).op('||')(
                    func.cast(func.concat('["', ret.id, '"]'), JSONB)
                )
            },
            synchronize_session=False
        )
        db.session.commit()

    get_redis_client().delete(attempts_key)
    return ret


@celery.task()
def workflow_task(obj_type: str, obj_ids: list, workspace_id: int, fields=None, run_all=False, pipeline_id=None, update_hosts=False):
    hosts_to_update = _process_entry(obj_type, obj_ids, workspace_id, fields=fields, run_all=run_all, pipeline_id=pipeline_id)
    if hosts_to_update:
        logger.debug("Updating hosts stats from workflow task...")
        update_host_stats.delay(hosts_to_update, [])


@celery.task()
def cleanup_stuck_pipelines():
    """Reset pipelines stuck in running state longer than configured timeout."""
    try:
        timeout = faraday_server.pipeline_running_timeout
        threshold = datetime.utcnow() - timedelta(seconds=timeout)
        stuck = db.session.query(Pipeline).filter(
            Pipeline.running == True,  # noqa: E712
            db.or_(Pipeline.running_since < threshold, Pipeline.running_since.is_(None))
        ).all()
        for pipeline in stuck:
            if pipeline.running_since is None:
                logger.error(
                    f"Pipeline {pipeline.id} in inconsistent state: running=True with running_since=NULL. "
                    f"This indicates corrupted data (likely a crash before running_since was set). Resetting."
                )
            else:
                logger.warning(
                    f"Resetting stuck pipeline {pipeline.id} (running since {pipeline.running_since})"
                )
            pipeline.running = False
            pipeline.running_since = None
        if stuck:
            db.session.commit()
            logger.info(f"Reset {len(stuck)} stuck pipeline(s)")
    except Exception as e:
        db.session.rollback()
        logger.exception(f"Failed to cleanup stuck pipelines: {e}")


@celery.task(ignore_result=False, acks_late=True, reject_on_worker_lost=True)
def create_host_task(workspace_id, command: dict, host):
    from faraday.server.api.modules.bulk_create import _create_host  # pylint: disable=import-outside-toplevel
    created_objects = {}
    if hasattr(db.engine, 'dispose'):
        db.engine.dispose()
    attempts_key = import_attempts_key('host', command['id'], [host])
    if not count_import_attempt(attempts_key):
        # Return instead of raising so the chord of the other hosts still finishes
        logger.error("Giving up on host %s after %s attempts", host.get('ip'), MAX_IMPORT_ATTEMPTS)
        _handle_incomplete_host(workspace_id, command['id'], host.get('ip'))
        return created_objects
    start_time = time.time()
    workspace = Workspace.query.filter_by(id=workspace_id).first()
    if not workspace:
        logger.error("Workspace %s not found", workspace_id)
        return created_objects
    logger.debug(f"Fetching ws took {time.time() - start_time}")
    try:
        logger.debug(f"Processing host {host['ip']}")
        created_objects = _create_host(workspace, host, command)
    except Exception as e:
        logger.error("Could not create host %s", e)
        db.session.rollback()
        _handle_incomplete_host(workspace_id, command['id'], host.get('ip'))
    else:
        if created_objects['vulns_failed']:
            mark_import_incomplete(command['id'])
        logger.info(f"Created {created_objects}")
    get_redis_client().delete(attempts_key)
    return created_objects


def _handle_incomplete_host(workspace_id, command_id, ip):
    mark_import_incomplete(command_id)
    # Some of its vulns may have been created, and its stats have to count them
    host = Host.query.filter_by(workspace_id=workspace_id, ip=ip).first()
    if host:
        calc_vulnerability_stats.delay(host.id)


@celery.task(ignore_result=False)
def pre_process_report_task(workspace_name: str, command_id: int, file_path: str,
                            plugin_id: Optional[int], user_id: Optional[int], ignore_info: bool,
                            dns_resolution: bool, vuln_tag: Optional[list] = None,
                            host_tag: Optional[list] = None, service_tag: Optional[list] = None, min_severity: Optional[str] = None,
                            max_severity: Optional[str] = None) -> None:
    from faraday.server.utils.reports_processor import process_report  # pylint: disable=import-outside-toplevel
    from faraday_plugins.plugins.manager import PluginsManager, ReportAnalyzer  # pylint: disable=import-outside-toplevel
    from faraday.settings.reports import ReportsSettings  # pylint: disable=import-outside-toplevel

    if not plugin_id:
        start_time = time.time()
        plugins_manager = PluginsManager(ReportsSettings.settings.custom_plugins_folder)
        report_analyzer = ReportAnalyzer(plugins_manager)
        plugin = report_analyzer.get_plugin(file_path)

        if not plugin:
            from faraday.server.utils.reports_processor import command_status_error  # pylint: disable=import-outside-toplevel
            logger.error("Could not get plugin for file")
            logger.info("Plugin analyzer took %s", time.time() - start_time)
            command_status_error(command_id)
            return

        logger.info(
            f"Plugin for file: {file_path} Plugin: {plugin.id}"
        )
        plugin_id = plugin.id
        logger.info("Plugin analyzer took %s", time.time() - start_time)

    process_report(
        workspace_name,
        command_id,
        file_path,
        plugin_id,
        user_id,
        ignore_info,
        dns_resolution,
        vuln_tag,
        host_tag,
        service_tag,
        min_severity,
        max_severity
    )


@celery.task()
def update_host_stats(
        hosts: List,
        services: List,
        workspace_name: str = None,
        workspace_id: int = None,
        workspace_ids: List = None,
        debouncer=None, sync=False,
        no_debounce: bool = None,
        command_id: int = None,
) -> None:
    start_time = datetime.utcnow()
    if no_debounce:  # For reports, we don't need to calculate host stats because they are already calculated.
        debounce_workspace_vulns_count_update(workspace_id=workspace_id)
        update_workspace_host_count(workspace_id=workspace_id)
        update_workspace_service_count(workspace_id=workspace_id)
        end_time = datetime.utcnow()
        logger.info(f"all calcs took {end_time - start_time}")
        if command_id:
            db.session.query(Command).filter(Command.id == command_id).update({
                Command.end_date: datetime.utcnow()
            })
            db.session.commit()
        return

    all_hosts = set(hosts)
    services_host_id = db.session.query(Service.host_id).filter(Service.id.in_(services)).all()
    for host_id in services_host_id:
        all_hosts.add(host_id[0])
    for host in all_hosts:
        # stat calc
        if faraday_server.celery_enabled and not sync:
            calc_vulnerability_stats.delay(host)
        else:
            calc_vulnerability_stats(host)
    if workspace_id:
        debounce_workspace_vulns_count_update(workspace_id=workspace_id, debouncer=debouncer)
        debounce_workspace_host_count(workspace_id=workspace_id, debouncer=debouncer)
        debounce_workspace_service_count(workspace_id=workspace_id, debouncer=debouncer)
    elif workspace_name:
        debounce_workspace_vulns_count_update(workspace_name=workspace_name, debouncer=debouncer)
        debounce_workspace_host_count(workspace_name=workspace_name, debouncer=debouncer)
        debounce_workspace_service_count(workspace_name=workspace_name, debouncer=debouncer)
    elif workspace_ids:
        for workspace_id in workspace_ids:
            debounce_workspace_vulns_count_update(workspace_id=workspace_id, debouncer=debouncer)
            debounce_workspace_host_count(workspace_id=workspace_id, debouncer=debouncer)
            debounce_workspace_service_count(workspace_id=workspace_id, debouncer=debouncer)
    if command_id:
        db.session.query(Command).filter(Command.id == command_id).update({
            Command.end_date: datetime.utcnow()
        })
        db.session.commit()


@celery.task()
def calc_vulnerability_stats(host_id: int) -> None:
    logger.debug(f"Calculating vulns stats for host {host_id}")
    severity_model_names = {
        'critical': 'vulnerability_critical_generic_count',
        'high': 'vulnerability_high_generic_count',
        'medium': 'vulnerability_medium_generic_count',
        'informational': 'vulnerability_info_generic_count',
        'low': 'vulnerability_low_generic_count',
        'unclassified': 'vulnerability_unclassified_generic_count',
    }
    severities_dict = {
        'vulnerability_critical_generic_count': 0,
        'vulnerability_high_generic_count': 0,
        'vulnerability_medium_generic_count': 0,
        'vulnerability_low_generic_count': 0,
        'vulnerability_info_generic_count': 0,
        'vulnerability_unclassified_generic_count': 0,
    }
    severities = db.session.query(func.count(VulnerabilityGeneric.severity), VulnerabilityGeneric.severity)\
        .join(Service, Service.id.in_([Vulnerability.service_id, VulnerabilityWeb.service_id]), isouter=True)\
        .join(Host, or_(Host.id == VulnerabilityGeneric.host_id, Host.id == Service.host_id))\
        .filter(or_(VulnerabilityGeneric.host_id == host_id,
                    and_(VulnerabilityGeneric.service_id == Service.id,
                         Service.host_id == host_id
                         )
                    )
                )\
        .group_by(VulnerabilityGeneric.severity).all()

    for severity in severities:
        severities_dict[severity_model_names[severity[1]]] = severity[0]
    logger.debug(f"Host vulns stats {severities_dict}")

    db.session.query(Host).filter(Host.id == host_id).update(severities_dict)
    db.session.commit()


@celery.task()
def update_failed_command_stats(debouncer=None):
    """
    Updates host stats for commands that have no end date and were created
    within the last 7 days. Skips old unfinished commands.
    It finds all persistent hosts created by these failed commands and
    triggers a stats update for their workspaces.
    """
    try:
        logger.info("Updating failed command stats")

        now = datetime.utcnow()
        seven_days_ago = now - timedelta(days=7)

        failed_commands_ids = [
            command for (command,) in db.session.query(Command.id)
            .filter(Command.end_date.is_(None), Command.create_date > seven_days_ago)
            .all()
        ]

        if not failed_commands_ids:
            logger.info("No failed commands found, skipping stats update")
            return

        hosts_ids = [
            host for (host,) in db.session.query(CommandObject.object_id)
            .filter(CommandObject.command_id.in_(failed_commands_ids),
                    CommandObject.object_type == 'host',
                    CommandObject.created_persistent.is_(True))
            .distinct()
            .all()
        ]

        if not hosts_ids:
            logger.info("No hosts created by failed commands, skipping stats update")
            return

        workspaces_ids = [
            workspace for (workspace,) in db.session.query(Host.workspace_id)
            .filter(Host.id.in_(hosts_ids))
            .distinct()
            .all()
        ]

        logger.info(f"Found {len(hosts_ids)} hosts created by failed commands")
        kwargs = {
            'hosts': hosts_ids,
            'services': [],
            'workspace_ids': workspaces_ids,
            'sync': True,
        }

        if faraday_server.celery_enabled:
            update_host_stats.delay(**kwargs)
        else:
            kwargs["debouncer"] = debouncer
            update_host_stats(**kwargs)
    except Exception as e:
        logger.error(f"Failed to update command stats: {e}")
    else:
        logger.info("Stats update complete")


@celery.task(ignore_result=True)
def create_bulk_update_commands_task(
    ids: list,
    workspace_ids: list,
    user_id,
    start_date: datetime,
):
    """Async task: create Command and CommandObject audit records for a bulk vuln update.

    Runs after the main UPDATE transaction commits. INSERT...SELECT filters by
    VulnerabilityGeneric.workspace_id + id, so deleted vulns are silently skipped.
    One Command per workspace, one CommandObject per vuln.
    """
    if not ids or not workspace_ids:
        return

    for workspace_id in workspace_ids:
        command = Command()
        command.workspace_id = workspace_id
        command.creator_id = user_id
        command.start_date = start_date
        command.tool = 'web_ui'
        command.command = 'bulk_update'
        db.session.add(command)
        db.session.flush()  # get command.id

        select_stmt = (
            db.session.query(
                VulnerabilityGeneric.id,
                literal('vulnerability'),
                literal(command.id),
                literal(workspace_id),
                literal(start_date),
                literal(False),
            ).filter(
                VulnerabilityGeneric.workspace_id == workspace_id,
                VulnerabilityGeneric.id.in_(ids),
            )
        )
        db.session.execute(
            sqlalchemy_insert(CommandObject).from_select(
                ['object_id', 'object_type', 'command_id', 'workspace_id', 'create_date', 'created_persistent'],
                select_stmt,
            )
        )
        db.session.commit()

    logger.debug(
        f"[bulk_update_commands] async INSERT commands for "
        f"{len(workspace_ids)} workspaces, {len(ids)} vulns"
    )


@celery.task(ignore_result=True)
def execute_debounced_action(debounce_key: str, expected_token: int) -> None:
    """
    Executes a debounced action ONLY if it is still the latest for debounce_key.
    Uses Redis WATCH/MULTI/EXEC to atomically claim execution rights BEFORE running
    the action, preventing duplicate execution when parallel Celery workers race.
    """
    _redis = get_redis_client()

    token_key = f"{debounce_key}:token"
    meta_key = f"{debounce_key}:meta"
    payload_key = f"{debounce_key}:payload"

    current_token_raw = _redis.get(token_key)
    if not current_token_raw:
        return

    try:
        current_token = int(current_token_raw)
    except ValueError:
        return

    if current_token != expected_token:
        # A newer event arrived for the same workspace + action; this task is obsolete.
        logger.debug(
            f"Debouncer(redis): skip stale token (key={debounce_key} expected={expected_token} current={current_token})"
        )
        return

    meta = _redis.hgetall(meta_key) or {}
    action_name = meta.get("action")
    if not action_name:
        return

    payload_raw = _redis.get(payload_key)
    if not payload_raw:
        return

    try:
        payload = json.loads(payload_raw)
    except json.JSONDecodeError:
        return

    parameters = payload.get("parameters") or {}

    # Explicit allowlist (prevents executing arbitrary things)
    action_map = {
        "update_workspace_host_count": update_workspace_host_count,
        "update_workspace_service_count": update_workspace_service_count,
        "update_workspace_vulns_count": update_workspace_vulns_count,
        "update_workspace_update_date": None,  # handled separately below
        "finalize_report": finalize_report,
    }

    if action_name not in action_map:
        logger.warning(f"Debouncer: unsupported action (action={action_name} key={debounce_key})")
        return

    # Atomically claim execution rights BEFORE running the action.
    # WATCH token_key so that if another worker already claimed or a newer debounce
    # arrived between our initial read and now, we get a WatchError and skip.
    pipe = _redis.pipeline()
    try:
        pipe.watch(token_key)
        token_now = pipe.get(token_key)  # immediate execution in WATCH mode
        if not token_now or int(token_now) != expected_token:
            pipe.unwatch()
            logger.debug(f"Debouncer(redis): skip, token changed before claim (key={debounce_key})")
            return
        pipe.multi()
        pipe.delete(token_key)
        pipe.delete(meta_key)
        pipe.delete(payload_key)
        pipe.execute()  # raises WatchError if token_key was modified between WATCH and EXEC
    except redis.WatchError:
        logger.info(f"Debouncer(redis): skip, lost race to another worker (key={debounce_key})")
        return
    finally:
        pipe.reset()

    # We hold exclusive execution rights — run the action exactly once.
    logger.info(
        f"Debouncer(redis): executing (action={action_name} key={debounce_key} token={expected_token} "
        f"params={list(parameters.keys())})"
    )
    if action_name == "update_workspace_update_date":
        workspace_id = parameters.get("workspace_id")
        update_date = parameters.get("update_date") or datetime.utcnow().isoformat()
        if workspace_id is None:
            return
        update_workspace_update_date({int(workspace_id): update_date})
    else:
        action = action_map[action_name]
        action(**parameters)

    logger.info(
        f"Debouncer(redis): completed (action={action_name} key={debounce_key} token={expected_token})"
    )
