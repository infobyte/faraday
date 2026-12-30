# Standard library imports
import json
from copy import deepcopy
from datetime import date, datetime, timedelta
from http.client import (
    BAD_REQUEST as HTTP_BAD_REQUEST,
    CREATED as HTTP_CREATED,
    FORBIDDEN as HTTP_FORBIDDEN,
    NOT_FOUND as HTTP_NOT_FOUND,
)
from json import dump as json_dump
from logging import getLogger
from random import choice
from re import findall
from string import ascii_uppercase, digits
from time import time
from typing import Type

# Related third party imports
from cvss import CVSS2, CVSS3, CVSS4
from flask import Blueprint, abort, g, jsonify, request
from flask_login import current_user
from marshmallow import (
    Schema,
    ValidationError,
    fields,
    post_load,
    utils,
    validates_schema,
)
from marshmallow.validate import OneOf, Range
from sqlalchemy import (
    Sequence,
    and_,
    case,
    func,
    select,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError

# Local application imports
from faraday.server.api.base import (
    AutoSchema,
    GenericWorkspacedView,
    get_workspace,
)
from faraday.server.api.modules import (
    hosts_base,
    services_base,
    vulns_base,
)
from faraday.server.api.modules.credentials import CredentialSchema
from faraday.server.api.modules.websocket_auth import require_agent_token
from faraday.server.config import CONST_FARADAY_HOME_PATH, faraday_server
from faraday.server.debouncer import update_workspace_vulns_count
from faraday.server.models import (
    AgentExecution,
    Command,
    CommandObject,
    Credential,
    CVE,
    Host,
    Hostname,
    Metadata,
    PolicyViolationVulnerabilityAssociation,
    Service,
    SeveritiesHistogram,
    Vulnerability,
    VulnerabilityReference,
    Workspace,
    association_table_vulnerabilities_credentials,
    cve_vulnerability_association,
    cwe_vulnerability_association,
    db,
    owasp_vulnerability_association,
)
from faraday.server.tasks import mark_import_incomplete, process_report_task
from faraday.server.utils.cvss import (
    get_base_score,
    get_environmental_score,
    get_exploitability_score,
    get_impact_score,
    get_propper_value,
    get_severity,
    get_temporal_score,
)
from faraday.server.utils.cwe import get_or_create_cwe
from faraday.server.utils.database import (
    get_conflict_object,
    get_object_type_for,
    is_unique_constraint_violation,
)
from faraday.server.utils.triage import imported_vuln_triaged
from faraday.server.utils.vulns import (
    create_cve_obj,
    create_policy_violation_obj,
    get_or_create_owasp,
)

bulk_create_api = Blueprint('bulk_create_api', __name__)
logger = getLogger(__name__)

# How many vulns are built and inserted at once. Doing all the vulns of a big asset
# in a single statement exhausts the memory of the worker.
VULNS_BATCH_SIZE = 1000


class VulnerabilitySchema(vulns_base.VulnerabilitySchema):
    credentials = fields.Nested('BulkCredentialSchema', many=True, load_default=[])

    class Meta(vulns_base.VulnerabilitySchema.Meta):
        extra_fields = ('run_date', 'credentials')
        fields = tuple(
            field_name for field_name in (vulns_base.VulnerabilitySchema.Meta.fields + extra_fields)
            if field_name not in ('parent', 'parent_type')
        )


class BulkVulnerabilityWebSchema(vulns_base.VulnerabilityWebSchema):
    credentials = fields.Nested('BulkCredentialSchema', many=True, load_default=[])

    class Meta(vulns_base.VulnerabilityWebSchema.Meta):
        extra_fields = ('run_date', 'credentials')
        fields = tuple(
            field_name for field_name in (vulns_base.VulnerabilityWebSchema.Meta.fields + extra_fields)
            if field_name not in ('parent', 'parent_type')
        )


class PolymorphicVulnerabilityField(fields.Field):
    """Used like a nested field with many objects, but it decides which
    schema to use based on the type of each vuln"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.many = kwargs.get('many', False)
        self.vuln_schema = VulnerabilitySchema()
        self.vulnweb_schema = BulkVulnerabilityWebSchema()

    def _deserialize(self, value, attr, data, **kwargs):
        if self.many and not utils.is_collection(value):
            self.fail('type', input=value, type=value.__class__.__name__)
        if self.many:
            return [self._deserialize_item(item) for item in value]
        return self._deserialize_item(value)

    def _deserialize_item(self, value):
        try:
            type_ = value.get('type')
        except AttributeError as e:
            raise ValidationError("Value is expected to be an object") from e
        if type_ == 'Vulnerability':
            schema = self.vuln_schema
        elif type_ == 'VulnerabilityWeb':
            schema = self.vulnweb_schema
        else:
            raise ValidationError('type must be "Vulnerability" or "VulnerabilityWeb"')
        return schema.load(value)


class BulkServiceSchema(services_base.ServiceSchema):
    """It's like the original service schema, but now it only uses port
    instead of ports (a single integer array). That field was only used
    to keep backwards compatibility with the Web UI"""
    port = fields.Integer(required=True,
                          validate=[Range(min=0, error="The value must be greater than or equal to 0")])
    vulnerabilities = PolymorphicVulnerabilityField(
        many=True,
        load_default=[],
    )

    def post_load_parent(self, data, **kwargs):
        # Don't require the parent field
        return

    class Meta(services_base.ServiceSchema.Meta):
        fields = tuple(
            field_name for field_name in services_base.ServiceSchema.Meta.fields
            if field_name not in ('parent', 'ports')
        ) + ('vulnerabilities',)


class HostBulkSchema(hosts_base.HostSchema):
    ip = fields.String(required=True)
    services = fields.Nested(
        BulkServiceSchema(many=True, context={'updating': False}),
        many=True,
        load_default=[],
    )
    vulnerabilities = fields.Nested(
        VulnerabilitySchema(many=True),
        many=True,
        load_default=[],
    )

    class Meta(hosts_base.HostSchema.Meta):
        fields = hosts_base.HostSchema.Meta.fields + ('services', 'vulnerabilities')

    @validates_schema
    def validate_schema(self, data, **kwargs):
        for vulnerability in data['vulnerabilities']:
            if vulnerability['type'] != 'vulnerability':
                raise ValidationError('Type "Vulnerability Web" cannot have "Host" type as a parent')


class BulkCommandSchema(AutoSchema):
    """The schema of faraday/server/api/modules/commandsrun.py has a lot
    of ugly things because of the Web UI backwards compatibility.

    I don't need that here, so I'll write a schema from scratch."""

    duration = fields.TimeDelta('microseconds', required=False)
    import_source = fields.String(validate=OneOf(Command.IMPORT_SOURCE), allow_none=True)

    class Meta:
        model = Command
        fields = (
            'command', 'duration', 'start_date', 'ip', 'hostname', 'params',
            'user', 'creator', 'tool', 'import_source',
        )

    @post_load
    def load_end_date(self, data, **kwargs):
        if 'duration' in data:
            duration = data.pop('duration')
            data['end_date'] = data['start_date'] + duration
        return data


class BulkCredentialSchema(CredentialSchema):
    """Credential schema for bulk_create.

    Inherits field-level validation from CredentialSchema. Omits
    workspace/vulnerability/metadata fields; endpoint defaults to ''
    instead of being required.
    """

    endpoint = fields.String(load_default='')

    class Meta(CredentialSchema.Meta):
        fields = ('username', 'password', 'endpoint', 'leak_date', 'owned')


class BulkCreateSchema(Schema):
    hosts = fields.Nested(
        HostBulkSchema(many=True),
        many=True,
        required=True,
    )
    command = fields.Nested(
        BulkCommandSchema(),
        required=True,
    )
    credentials = fields.Nested(
        BulkCredentialSchema(many=True),
        many=True,
        load_default=[],
    )
    execution_id = fields.Integer(attribute='execution_id')


def get_or_create(ws: Workspace, model_class: Type[Metadata], data: dict):
    """Check for conflicts and create a new object

    It is passed the data parsed by the marshmallow schema (it
    transform from raw post data to a JSON)
    """
    nested = db.session.begin_nested()
    obj = None
    try:
        obj = model_class(**data)
        obj.workspace = ws
        db.session.add(obj)
        db.session.commit()
    except IntegrityError as ex:
        if not is_unique_constraint_violation(ex):
            raise
        nested.rollback()
        conflict_obj = get_conflict_object(db.session, obj, data, ws)
        if conflict_obj:
            return False, conflict_obj
        else:
            raise
    return True, obj


def get_host_size(host: list) -> int:
    return len(json.dumps(host).encode('utf-8'))


def bulk_create(ws: Workspace,
                command: [Command],
                data: dict,
                data_already_deserialized: bool = False,
                set_end_date: bool = True):

    logger.info("Init bulk create process")

    if data_already_deserialized is False:
        schema = BulkCreateSchema()
        data = schema.load(data)

    _update_command(command.id, data['command'])

    command_dict = {'id': command.id, 'tool': command.tool, 'user': command.user}
    workspace_id = ws.id

    for credential_data in data.get('credentials', []):
        get_or_create(ws, Credential, credential_data)
    if data.get('credentials'):
        db.session.commit()

    hosts_to_create = len(data['hosts'])
    if hosts_to_create > 0:
        logger.debug(f"Needs to create {hosts_to_create} hosts...")

        if faraday_server.celery_enabled:
            _hosts_to_create = []
            _current_size = 0
            tasks = []
            for host in data['hosts']:
                logger.info(f"Current size of Message: {_current_size}")
                _host_size = get_host_size(host)
                # A host bigger than the limit goes alone, never after an empty message
                if not _hosts_to_create or (_current_size + _host_size) < faraday_server.max_task_message_size:
                    logger.debug(f"Appending host {host['ip']}")
                    _hosts_to_create.append(host)
                    _current_size += _host_size
                else:
                    logger.debug("Sending task to celery")
                    task = process_report_task.delay(workspace_id, command_dict, _hosts_to_create)
                    tasks.append(task.id)
                    _current_size = _host_size
                    _hosts_to_create = [host]
            # Processing the tail of hosts
            if _hosts_to_create:
                task = process_report_task.delay(workspace_id, command_dict, _hosts_to_create)
                tasks.append(task.id)
            return tasks

        # just in case celery is not configured
        for host in data['hosts']:
            if _create_host(ws, host, command_dict)['vulns_failed']:
                mark_import_incomplete(command_dict['id'])
    else:
        logger.info("No hosts to create")

    # TODO: Add this in professional
    if 'command' in data and set_end_date:
        command.end_date = datetime.utcnow() if command.end_date is None else command.end_date
        update_workspace_vulns_count(workspace_id=workspace_id)
        db.session.commit()


def _agent_execution_command(agent_execution: AgentExecution, command_json: dict) -> dict:
    command = {
        'tool': agent_execution.executor.agent.name,
        'command': agent_execution.executor.name,
        'user': '',
        'hostname': '',
        'params': ', '.join(f'{key}={value}' for key, value in agent_execution.parameters_data.items()),
        'import_source': 'agent',
        'start_date': command_json.get('start_date') or agent_execution.command.start_date.isoformat(),
    }
    if command_json.get('duration') is not None:
        command['duration'] = command_json['duration']
    return command


def _update_command(command_id: int, command_data: dict):
    command = db.session.query(Command).filter(Command.id == command_id)
    command.update(command_data)
    db.session.commit()
    return command


def get_created_tuple(obj: object) -> tuple:
    return deepcopy(obj.__class__.__name__), deepcopy(obj.id), deepcopy(obj.workspace.id)


def _create_host(ws, host_data, command: dict):
    logger.debug("Trying to create host...")
    start_time = time()
    hostnames = host_data.pop('hostnames', [])
    _services = host_data.pop('services', [])
    _vulns = host_data.pop('vulnerabilities', [])
    # Remove credentials if any
    host_data.pop('credentials', [])

    created_updated_count = {'created': 0, 'updated': 0, 'vulns_failed': 0, 'host_id': None}

    host = None
    try:
        created, host = get_or_create(ws, Host, host_data)
        created_updated_count['host_id'] = host.id
    except Exception as e:
        logger.exception("Could not create host %s", host_data['ip'], exc_info=e)

    if not host:
        logger.error("Failed host creation/retrieval")
        abort(400)

    for name in set(hostnames).difference(set(map(lambda x: x.name, host.hostnames))):
        db.session.add(Hostname(name=name, host=host, workspace=ws))
    db.session.commit()

    # if command is not None // white?
    _create_command_object_for(ws, created, host, command)
    total_services = len(_services)
    if total_services > 0:
        logger.debug(f"Needs to create {total_services} services...")
        for service_data in _services:
            _result = _create_service(ws, host, service_data, command)
            created_updated_count['created'] += _result['created']
            created_updated_count['updated'] += _result['updated']
            created_updated_count['vulns_failed'] += _result['vulns_failed']

    start_time_vulns = time()
    if _vulns:
        logger.debug(f"Needs to create {len(_vulns)} vulns...")
        _result = _create_vulns(ws, host, _vulns, command, _create_hostvuln)
        for key in ('created', 'updated', 'vulns_failed'):
            created_updated_count[key] += _result[key]

    logger.debug(f"Host vulnerabilities creation took {time() - start_time_vulns}."
                 f" Created: {created_updated_count['created']}."
                 f" Updated: {created_updated_count['updated']}"
                 )

    logger.debug(f"Create host took {time() - start_time}")

    return created_updated_count


def _create_vulns(ws, parent, vulns_data, command: dict, create_vuln):
    """Create the vulns of a host or a service in batches and return the counters.

    A vuln that fails to be built is skipped and a batch that fails to be inserted is
    discarded. Both are counted in vulns_failed and the rest are still created. Some
    vulns of a failed batch may be stored if it failed while saving their relationships.
    """
    counters = {'created': 0, 'updated': 0, 'vulns_failed': 0}
    for start in range(0, len(vulns_data), VULNS_BATCH_SIZE):
        batch = vulns_data[start:start + VULNS_BATCH_SIZE]
        rows, processed_data, skipped = _build_vulns_batch(ws, parent, batch, command, create_vuln)
        counters['vulns_failed'] += skipped
        if not rows:
            continue
        try:
            result = insert_vulnerabilities(rows, processed_data, workspace_id=ws.id)
        except Exception as e:
            db.session.rollback()
            logger.exception("Could not insert a batch of %s vulns", len(rows), exc_info=e)
            counters['vulns_failed'] += len(rows)
            continue
        counters['created'] += result['created']
        counters['updated'] += result['updated']
        # flask_sqlalchemy records every statement and its parameters until the app
        # context ends, which would keep all the batches in memory
        g.pop('_sqlalchemy_queries', None)
    return counters


def _build_vulns_batch(ws, parent, batch, command: dict, create_vuln):
    rows = {}
    processed_data = {}
    skipped = 0
    for vuln_data in batch:
        logger.debug("Creating vulnerability %s", vuln_data)
        try:
            vuln_processed_data, vuln_id = create_vuln(ws, parent, vuln_data, command)
        except Exception as e:
            # Building a vuln queries the database, so the failure may have left the
            # transaction aborted
            db.session.rollback()
            logger.warning("Skipping vulnerability for %s %s: %s", type(parent).__name__.lower(), parent.id, e)
            skipped += 1
            continue
        row = vuln_processed_data[vuln_id]['vuln_data']
        # Postgres rejects a statement that upserts the same vuln twice
        key = _vuln_unique_key(row)
        if key not in rows:
            rows[key] = row
            processed_data.update(vuln_processed_data)
        else:
            _merge_repeated_vuln(processed_data[rows[key]['id']], rows[key]['id'], vuln_processed_data[vuln_id])
    return list(rows.values()), processed_data, skipped


def _merge_repeated_vuln(kept: dict, kept_id: int, repeated: dict):
    """Keep the references and credentials that a repeated vuln adds.

    Everything else, including status and custom_fields, comes from the first one.
    A repeated vuln in a later batch can still change those two through the upsert.
    """
    for reference in repeated['references']:
        reference['vulnerability_id'] = kept_id
        kept['references'].append(reference)
    kept['credential_ids'].extend(repeated['credential_ids'])


def _vuln_unique_key(row: dict) -> tuple:
    """The columns of the unique index of vulns that can differ inside a batch."""
    columns = ('name', 'description', 'type', 'method', 'parameter_name', 'path', 'website', 'source_code_id')
    # A missing field is stored as blank, so both are the same vuln
    return tuple(row.get(column, '') for column in columns)


def insert_vulnerabilities(host_vulns_created, processed_data, workspace_id=None):
    stmt = insert(Vulnerability).values(host_vulns_created)
    # A repeated detection (incoming open or re-opened) refreshes last_detected
    # and update_date, whether or not the status changes.
    import_time = datetime.utcnow()
    detected = stmt.excluded.status.in_(['open', 're-opened'])
    status_closing = and_(stmt.excluded.status == 'closed', Vulnerability.status.in_(['open', 're-opened']))
    on_update_stmt = stmt.on_conflict_do_update(
        index_elements=[func.md5(text('name')),
                        func.md5(text('description')),
                        text('type'),
                        func.COALESCE(text('host_id'), -1),
                        func.COALESCE(text('service_id'), -1),
                        func.COALESCE(func.md5(text('method')), ''),
                        func.COALESCE(func.md5(text('parameter_name')), ''),
                        func.COALESCE(func.md5(text('path')), ''),
                        func.COALESCE(func.md5(text('website')), ''),
                        text('workspace_id'),
                        func.COALESCE(text('source_code_id'), -1)
                        ],
        set_={
            "_tmp_id": stmt.excluded.id,
            "status": case(
                # If the incoming status is closed and existing is open/reopened, close it
                (status_closing, 'closed'),
                # If incoming vuln exists and is open and the current status is closed, reopen it,
                # unless it's a false positive: it stays closed (its last_detected is still bumped)
                (and_(
                    detected,
                    Vulnerability.status == 'closed',
                    Vulnerability.false_positive.is_(False),
                ), 're-opened'),
                # Keep existing status as default
                else_=Vulnerability.status
            ),
            # Closing it is a triage by the importer, the same as a user closing it by hand.
            # Reopening it doesn't change triaged. (apply_triage_rules with source=SOURCE_IMPORT)
            "triaged": case((status_closing, true()), else_=Vulnerability.triaged),
            "triaged_by_id": case((status_closing, stmt.excluded.creator_id), else_=Vulnerability.triaged_by_id),
            "triaged_at": case((status_closing, import_time), else_=Vulnerability.triaged_at),
            "last_detected": case((detected, import_time), else_=Vulnerability.last_detected),
            "custom_fields": stmt.excluded.custom_fields,
            "update_date": case((detected, import_time), else_=Vulnerability.update_date),
        }
    ).returning(Vulnerability.id, Vulnerability._tmp_id)
    result = db.session.execute(on_update_stmt)
    db.session.commit()
    total_result = manage_relationships(
        processed_data,
        result,
        workspace_id=workspace_id
    )
    return total_result


def set_histogram(histogram, vuln_data):
    severity = vuln_data['severity']
    confirmed = vuln_data['confirmed']

    logger.debug("Setting histogram severity %s %s", severity, confirmed)
    histogram['critical'] += 1 if severity == 'critical' else 0
    histogram['high'] += 1 if severity == 'high' else 0
    histogram['medium'] += 1 if severity == 'medium' else 0
    histogram['confirmed'] += 1 if confirmed else 0


def _create_or_update_histogram(histogram: dict = None) -> None:
    logger.debug("Creating histogram into database %s", histogram)
    if histogram is None:
        logger.error("Workspace with None value. Histogram could not be updated")
        return
    stmt = insert(SeveritiesHistogram).values(histogram)
    sh = SeveritiesHistogram.__table__
    on_update_stmt = stmt.on_conflict_do_update(
        index_elements=[sh.c.date, sh.c.workspace_id],
        set_={
            "critical": sh.c.critical + stmt.excluded.critical,
            "high": sh.c.high + stmt.excluded.high,
            "medium": sh.c.medium + stmt.excluded.medium,
            "confirmed": sh.c.confirmed + stmt.excluded.confirmed,
        }
    )
    db.session.execute(on_update_stmt)


def manage_relationships(processed_data, result, workspace_id=None):
    references_created = []
    command_objects_created = []
    cve_association_created = []
    owasp_object_created = []
    cwe_object_created = []
    policy_object_created = []
    credential_association_created = []
    created = 0
    updated = 0

    if not workspace_id:
        logger.error('Workspace id not provided')
        return

    histogram = {'workspace_id': workspace_id, 'date': date.today(), 'high': 0, 'critical': 0, 'medium': 0, 'confirmed': 0}

    for r in result:
        if r[1]:
            v_id = r[0]
            data = processed_data.get(r[1], None)
            logger.debug(f"Found conflict {r[0]}/{r[1]}")
            # Delete from lists
            logger.debug(f"Data On conflict {data}")
            if data['references']:
                for reference in data['references']:
                    reference_sequence_id = db.session.scalar(
                        select(Sequence('vulnerability_reference_id_seq').next_value()))
                    logger.debug(f"Found reference {reference} for vulnerability {v_id}")
                    reference['id'] = reference_sequence_id
                    reference['vulnerability_id'] = v_id
                    references_created.append(reference)
            credentials_ids = data.get('credential_ids')
            if credentials_ids:
                for cred_id in set(credentials_ids):
                    credential_association_created.append(
                        {'vulnerability_id': v_id, 'credential_id': cred_id}
                    )
            logger.debug(f"Data vulnerability On conflict {data['vuln_data']}")
            updated += 1
            set_histogram(histogram, data['vuln_data'])
        else:
            created += 1
            v_id = r[0]
            data = processed_data.get(v_id, None)
            set_histogram(histogram, data['vuln_data'])
            logger.debug(f"{data.keys()} all data *************")
            logger.debug(f"{data['vuln_data'].keys()} all data *************")
            if data['cve_associations']:
                for cve_association in data['cve_associations']:
                    logger.debug(f"Found cve_association {cve_association} for vulnerability {r[0]}")
                    cve_association_created.append(cve_association)
            logger.debug(f"Processing references for {v_id}")
            if data['references']:
                for reference in data['references']:
                    reference_sequence_id = db.session.scalar(
                        select(Sequence('vulnerability_reference_id_seq').next_value()))
                    logger.debug(f"Found reference {reference} for vulnerability {r[0]}")
                    reference['id'] = reference_sequence_id
                    references_created.append(reference)
            logger.debug(f"Processing command for {v_id}")
            if data['command']:
                command_object_sequence_id = db.session.scalar(
                    select(Sequence('command_object_id_seq').next_value()))
                data['command']['id'] = command_object_sequence_id
                command_objects_created.append(data['command'])
            for owasp_object in data['owasp_objects']:
                owasp_object_created.append(owasp_object)
            for cwe_association in data['cwe_associations']:
                cwe_object_created.append(cwe_association)
            for policy in data['policy_violations_associations']:
                policy_object_created.append(policy)
            credentials_ids = data.get('credential_ids')
            if credentials_ids:
                for cred_id in set(credentials_ids):
                    credential_association_created.append(
                        {'vulnerability_id': v_id, 'credential_id': cred_id}
                    )
    # TODO: Improve with an iterator
    if references_created:
        stmt = insert(VulnerabilityReference).values(references_created).on_conflict_do_nothing()
        db.session.execute(stmt)
    if cve_association_created:
        stmt = cve_vulnerability_association.insert().values(cve_association_created)
        db.session.execute(stmt)
    if command_objects_created:
        stmt = insert(CommandObject).values(command_objects_created).on_conflict_do_nothing()
        db.session.execute(stmt)
    if owasp_object_created:
        stmt = insert(owasp_vulnerability_association).values(owasp_object_created).on_conflict_do_nothing()
        db.session.execute(stmt)
    if cwe_object_created:
        stmt = insert(cwe_vulnerability_association).values(cwe_object_created).on_conflict_do_nothing()
        db.session.execute(stmt)
    if policy_object_created:
        stmt = insert(PolicyViolationVulnerabilityAssociation).values(policy_object_created).on_conflict_do_nothing()
        db.session.execute(stmt)
    if credential_association_created:
        unique_pairs = {
            (a['vulnerability_id'], a['credential_id']) for a in credential_association_created
        }
        stmt = insert(association_table_vulnerabilities_credentials).values(
            [{'vulnerability_id': v_id, 'credential_id': c_id} for v_id, c_id in unique_pairs]
        ).on_conflict_do_nothing()
        db.session.execute(stmt)
    _create_or_update_histogram(histogram)
    db.session.commit()

    return {'created': created, 'updated': updated}


def _create_command_object_for(ws, created, obj, command: dict):
    assert command is not None
    data = {
        'object_id': obj.id,
        'object_type': get_object_type_for(obj),
        'command_id': command['id'],
        'created_persistent': created,
        'workspace': ws,
    }
    get_or_create(ws, CommandObject, data)
    db.session.commit()


def _create_command_json(ws_id: int, obj_id: int, command: dict) -> dict:
    assert command is not None
    data = {
        'object_id': obj_id,
        'object_type': 'vulnerability',
        'command_id': command['id'],
        'created_persistent': True,  # TODO: are we using this?
        'workspace_id': ws_id,
    }
    return data


def _update_service(service: Service, service_data: dict) -> Service:
    keys = ['version', 'description', 'name', 'status', 'owned']
    updated = False

    for key in keys:
        if key == 'owned':
            value = service_data.get(key, False)
        else:
            value = service_data.get(key, '')
        if value != getattr(service, key):
            setattr(service, key, value)
            updated = True

    if updated:
        service.update_date = datetime.utcnow()

    return service


def _create_service(ws, host, service_data, command: dict):
    service_data = service_data.copy()
    _vulns = service_data.pop('vulnerabilities', [])
    service_data['host'] = host
    created_updated_count = {'created': 0, 'updated': 0, 'vulns_failed': 0}
    # Remove credentials if any
    service_data.pop('credentials', [])

    created, service = get_or_create(ws, Service, service_data)

    if not created:
        service = _update_service(service, service_data)

    _create_command_object_for(ws, created, service, command)

    start_time_vulns = time()
    if _vulns:
        logger.debug(f"Needs to create {len(_vulns)} service vulns...")
        created_updated_count = _create_vulns(ws, service, _vulns, command, _create_servicevuln)

    logger.debug(f"Service vulnerabilities creation took {time() - start_time_vulns}")

    return created_updated_count


def validate_vuln_type(vulnerability):
    if vulnerability['type'] not in ['vulnerability', 'Vulnerability', 'VulnerabilityWeb', 'vulnerability_web']:
        raise ValidationError("unknown type")

    if 'host' in vulnerability and vulnerability['type'] not in ['vulnerability', 'Vulnerability']:
        raise ValidationError('Type must be "Vulnerability"')

    return True


def get_run_date(run_date_string):
    run_date = None
    if run_date_string:
        try:
            run_timestamp = float(run_date_string)
            run_date = datetime.utcfromtimestamp(run_timestamp)
            if (datetime.utcnow() + timedelta(hours=24)) < run_date:
                run_date = None
                logger.debug("Run date (%s) is greater than allowed", run_date)
        except ValueError:
            logger.error("Error converting [%s] to a valid date", run_date_string)
            raise
    return run_date


def _create_vuln(ws, vuln_data, command: dict, **kwargs):
    """Create standard or web vulnerabilities"""
    assert 'host' in kwargs or 'service' in kwargs
    assert not ('host' in kwargs and 'service' in kwargs)

    vuln_data = vuln_data.copy()
    vuln_data.update(kwargs)

    try:
        validate_vuln_type(vuln_data)
    except ValidationError as e:
        logger.exception("Invalid vulnerability type", exc_info=e)
        raise

    try:
        run_date = get_run_date(vuln_data.pop('run_date', None))
    except ValueError as e:
        logger.exception("Could not get run date", exc_info=e)
        raise

    if run_date:
        vuln_data['create_date'] = run_date

    vuln_data['last_detected'] = None
    if vuln_data.get('status') != 'closed':
        vuln_data['last_detected'] = datetime.utcnow()

    tool = vuln_data.get('tool', '')
    # TODO: Check in professional
    if not tool:
        if command:
            vuln_data['tool'] = command['tool']
        else:
            vuln_data['tool'] = 'Web UI'

    try:
        vuln_data['id'] = db.session.scalar(select(Sequence('vulnerability_id_seq').next_value()))
        logger.debug(f"Vulnerability seq id {vuln_data['id']}")
    except Exception as e:
        logger.error("Could not get vulnerability sequence.", exc_info=e)
        raise

    vuln_data['workspace_id'] = ws.id
    processed_data = set_relationships_data(ws, vuln_data, command)

    if 'host' in vuln_data:
        vuln_data['host_id'] = vuln_data['host'].id
    elif 'service' in vuln_data:
        vuln_data['service_id'] = vuln_data['service'].id
    else:
        logger.error("No service/host object found in vulnerability creation")
        raise ValueError("No service/host object found in vulnerability creation")

    set_cvss_data(vuln_data)

    # TODO: Default 0?
    vuln_data['risk'] = None

    # We need to remove this fields for insert statement. They are not part of sql table.
    vuln_data.pop("host", None)
    vuln_data.pop("service", None)

    # This should not happen but just in case ...
    # Improve this with marshmallow
    # All rows must have the same fields in insert statement
    if 'confirmed' not in vuln_data:
        vuln_data['confirmed'] = False
    # Imports don't mark false positives. A plugin that reports the vuln closed or
    # confirmed triages it, on behalf of the user who uploaded the report.
    vuln_data['false_positive'] = False
    vuln_data['triaged'] = imported_vuln_triaged(vuln_data['confirmed'], vuln_data.get('status'))
    vuln_data['triaged_by_id'] = vuln_data.get('creator_id') if vuln_data['triaged'] else None
    vuln_data['triaged_at'] = datetime.utcnow() if vuln_data['triaged'] else None
    if 'status_code' not in vuln_data:
        vuln_data['status_code'] = None
    if 'external_id' not in vuln_data:
        vuln_data['external_id'] = ''
    elif vuln_data['external_id'] is None:
        vuln_data['external_id'] = ''
    if 'impact_integrity' not in vuln_data:
        vuln_data['impact_integrity'] = False
    if 'impact_confidentiality' not in vuln_data:
        vuln_data['impact_confidentiality'] = False

    # TODO: improve
    processed_data[vuln_data['id']]['vuln_data'] = vuln_data

    return processed_data, vuln_data['id']


def set_cvss_data(vuln_data):
    set_cvss4_data(vuln_data)
    set_cvss3_data(vuln_data)
    set_cvss2(vuln_data)


def set_cvss2(vuln_data):
    init_cvss2_data(vuln_data)
    vs2 = vuln_data.pop('cvss2_vector_string', None)
    if vs2:
        try:
            cvss_instance = CVSS2(vs2)
            vuln_data['_cvss2_vector_string'] = vs2
            vuln_data['cvss2_base_score'] = get_base_score(cvss_instance)
            vuln_data['cvss2_base_severity'] = get_severity(cvss_instance, 'B')
            vuln_data['cvss2_temporal_score'] = get_temporal_score(cvss_instance)
            vuln_data['cvss2_temporal_severity'] = get_severity(cvss_instance, 'T')
            vuln_data['cvss2_environmental_score'] = get_environmental_score(cvss_instance)
            vuln_data['cvss2_environmental_severity'] = get_severity(cvss_instance, 'E')
            vuln_data['cvss2_access_vector'] = get_propper_value(cvss_instance, 'AV')
            vuln_data['cvss2_access_complexity'] = get_propper_value(cvss_instance, 'AC')
            vuln_data['cvss2_authentication'] = get_propper_value(cvss_instance, 'Au')
            vuln_data['cvss2_confidentiality_impact'] = get_propper_value(cvss_instance, 'C')
            vuln_data['cvss2_integrity_impact'] = get_propper_value(cvss_instance, 'I')
            vuln_data['cvss2_availability_impact'] = get_propper_value(cvss_instance, 'A')
            vuln_data['cvss2_exploitability'] = get_propper_value(cvss_instance, 'E')
            vuln_data['cvss2_remediation_level'] = get_propper_value(cvss_instance, 'RL')
            vuln_data['cvss2_report_confidence'] = get_propper_value(cvss_instance, 'RC')
            vuln_data['cvss2_collateral_damage_potential'] = get_propper_value(cvss_instance, 'CDP')
            vuln_data['cvss2_target_distribution'] = get_propper_value(cvss_instance, 'TD')
            vuln_data['cvss2_confidentiality_requirement'] = get_propper_value(cvss_instance, 'CR')
            vuln_data['cvss2_integrity_requirement'] = get_propper_value(cvss_instance, 'IR')
            vuln_data['cvss2_availability_requirement'] = get_propper_value(cvss_instance, 'AR')
            vuln_data['cvss2_exploitability_score'] = get_exploitability_score(cvss_instance)
            vuln_data['cvss2_impact_score'] = get_impact_score(cvss_instance)
        except Exception as e:
            logger.exception("Could not create cvss2", exc_info=e)


def init_cvss2_data(vuln_data):
    vuln_data['_cvss2_vector_string'] = None
    vuln_data['cvss2_base_score'] = None
    vuln_data['cvss2_base_severity'] = None
    vuln_data['cvss2_temporal_score'] = None
    vuln_data['cvss2_temporal_severity'] = None
    vuln_data['cvss2_environmental_score'] = None
    vuln_data['cvss2_environmental_severity'] = None
    vuln_data['cvss2_access_vector'] = None
    vuln_data['cvss2_access_complexity'] = None
    vuln_data['cvss2_authentication'] = None
    vuln_data['cvss2_confidentiality_impact'] = None
    vuln_data['cvss2_integrity_impact'] = None
    vuln_data['cvss2_availability_impact'] = None
    vuln_data['cvss2_exploitability'] = None
    vuln_data['cvss2_remediation_level'] = None
    vuln_data['cvss2_report_confidence'] = None
    vuln_data['cvss2_collateral_damage_potential'] = None
    vuln_data['cvss2_target_distribution'] = None
    vuln_data['cvss2_confidentiality_requirement'] = None
    vuln_data['cvss2_integrity_requirement'] = None
    vuln_data['cvss2_availability_requirement'] = None
    vuln_data['cvss2_exploitability_score'] = None
    vuln_data['cvss2_impact_score'] = None


def set_cvss3_data(vuln_data):
    init_cvss3_data(vuln_data)
    vs3 = vuln_data.pop('cvss3_vector_string', None)
    if vs3:
        try:
            cvss_instance = CVSS3(vs3)
            vuln_data['_cvss3_vector_string'] = vs3
            vuln_data['cvss3_base_score'] = get_base_score(cvss_instance)
            vuln_data['cvss3_base_severity'] = get_severity(cvss_instance, 'B')
            vuln_data['cvss3_temporal_score'] = get_temporal_score(cvss_instance)
            vuln_data['cvss3_temporal_severity'] = get_severity(cvss_instance, 'T')
            vuln_data['cvss3_environmental_score'] = get_environmental_score(cvss_instance)
            vuln_data['cvss3_environmental_severity'] = get_severity(cvss_instance, 'E')
            vuln_data['cvss3_attack_vector'] = get_propper_value(cvss_instance, 'AV')
            vuln_data['cvss3_attack_complexity'] = get_propper_value(cvss_instance, 'AC')
            vuln_data['cvss3_privileges_required'] = get_propper_value(cvss_instance, 'PR')
            vuln_data['cvss3_user_interaction'] = get_propper_value(cvss_instance, 'UI')
            vuln_data['cvss3_scope'] = get_propper_value(cvss_instance, 'S')
            vuln_data['cvss3_confidentiality_impact'] = get_propper_value(cvss_instance, 'C')
            vuln_data['cvss3_integrity_impact'] = get_propper_value(cvss_instance, 'I')
            vuln_data['cvss3_availability_impact'] = get_propper_value(cvss_instance, 'A')
            vuln_data['cvss3_exploit_code_maturity'] = get_propper_value(cvss_instance, 'E')
            vuln_data['cvss3_remediation_level'] = get_propper_value(cvss_instance, 'RL')
            vuln_data['cvss3_report_confidence'] = get_propper_value(cvss_instance, 'RC')
            vuln_data['cvss3_confidentiality_requirement'] = get_propper_value(cvss_instance, 'CR')
            vuln_data['cvss3_integrity_requirement'] = get_propper_value(cvss_instance, 'IR')
            vuln_data['cvss3_availability_requirement'] = get_propper_value(cvss_instance, 'AR')
            vuln_data['cvss3_modified_attack_vector'] = get_propper_value(cvss_instance, 'MAV')
            vuln_data['cvss3_modified_attack_complexity'] = get_propper_value(cvss_instance, 'MAC')
            vuln_data['cvss3_modified_privileges_required'] = get_propper_value(cvss_instance, 'MPR')
            vuln_data['cvss3_modified_user_interaction'] = get_propper_value(cvss_instance, 'MUI')
            vuln_data['cvss3_modified_scope'] = get_propper_value(cvss_instance, 'MS')
            vuln_data['cvss3_modified_confidentiality_impact'] = get_propper_value(cvss_instance, 'MC')
            vuln_data['cvss3_modified_integrity_impact'] = get_propper_value(cvss_instance, 'MI')
            vuln_data['cvss3_modified_availability_impact'] = get_propper_value(cvss_instance, 'MA')
            vuln_data['cvss3_exploitability_score'] = get_exploitability_score(cvss_instance)
            vuln_data['cvss3_impact_score'] = get_impact_score(cvss_instance)
        except Exception as e:
            logger.exception("Could not create cvss3", exc_info=e)


def init_cvss3_data(vuln_data):
    vuln_data['_cvss3_vector_string'] = None
    vuln_data['cvss3_base_score'] = None
    vuln_data['cvss3_base_severity'] = None
    vuln_data['cvss3_temporal_score'] = None
    vuln_data['cvss3_temporal_severity'] = None
    vuln_data['cvss3_environmental_score'] = None
    vuln_data['cvss3_environmental_severity'] = None
    vuln_data['cvss3_attack_vector'] = None
    vuln_data['cvss3_attack_complexity'] = None
    vuln_data['cvss3_privileges_required'] = None
    vuln_data['cvss3_user_interaction'] = None
    vuln_data['cvss3_scope'] = None
    vuln_data['cvss3_confidentiality_impact'] = None
    vuln_data['cvss3_integrity_impact'] = None
    vuln_data['cvss3_availability_impact'] = None
    vuln_data['cvss3_exploit_code_maturity'] = None
    vuln_data['cvss3_remediation_level'] = None
    vuln_data['cvss3_report_confidence'] = None
    vuln_data['cvss3_confidentiality_requirement'] = None
    vuln_data['cvss3_integrity_requirement'] = None
    vuln_data['cvss3_availability_requirement'] = None
    vuln_data['cvss3_modified_attack_vector'] = None
    vuln_data['cvss3_modified_attack_complexity'] = None
    vuln_data['cvss3_modified_privileges_required'] = None
    vuln_data['cvss3_modified_user_interaction'] = None
    vuln_data['cvss3_modified_scope'] = None
    vuln_data['cvss3_modified_confidentiality_impact'] = None
    vuln_data['cvss3_modified_integrity_impact'] = None
    vuln_data['cvss3_modified_availability_impact'] = None
    vuln_data['cvss3_exploitability_score'] = None
    vuln_data['cvss3_impact_score'] = None


def init_cvss4_data(vuln_data):
    vuln_data['_cvss4_vector_string'] = None
    vuln_data['cvss4_base_score'] = None
    vuln_data['cvss4_base_severity'] = None
    vuln_data['cvss4_attack_vector'] = None
    vuln_data['cvss4_attack_complexity'] = None
    vuln_data['cvss4_attack_requirements'] = None
    vuln_data['cvss4_privileges_required'] = None
    vuln_data['cvss4_user_interaction'] = None
    vuln_data['cvss4_vulnerable_system_confidentiality_impact'] = None
    vuln_data['cvss4_subsequent_system_confidentiality_impact'] = None
    vuln_data['cvss4_vulnerable_system_integrity_impact'] = None
    vuln_data['cvss4_subsequent_system_integrity_impact'] = None
    vuln_data['cvss4_vulnerable_system_availability_impact'] = None
    vuln_data['cvss4_subsequent_system_availability_impact'] = None
    vuln_data['cvss4_safety'] = None
    vuln_data['cvss4_automatable'] = None
    vuln_data['cvss4_recovery'] = None
    vuln_data['cvss4_value_density'] = None
    vuln_data['cvss4_vulnerability_response_effort'] = None
    vuln_data['cvss4_provider_urgency'] = None
    vuln_data['cvss4_modified_attack_vector'] = None
    vuln_data['cvss4_modified_attack_complexity'] = None
    vuln_data['cvss4_modified_attack_requirements'] = None
    vuln_data['cvss4_modified_privileges_required'] = None
    vuln_data['cvss4_modified_user_interaction'] = None
    vuln_data['cvss4_modified_vulnerable_system_confidentiality_impact'] = None
    vuln_data['cvss4_modified_subsequent_system_confidentiality_impact'] = None
    vuln_data['cvss4_modified_vulnerable_system_integrity_impact'] = None
    vuln_data['cvss4_modified_subsequent_system_integrity_impact'] = None
    vuln_data['cvss4_modified_vulnerable_system_availability_impact'] = None
    vuln_data['cvss4_modified_subsequent_system_availability_impact'] = None
    vuln_data['cvss4_confidentiality_requirement'] = None
    vuln_data['cvss4_integrity_requirement'] = None
    vuln_data['cvss4_availability_requirement'] = None
    vuln_data['cvss4_exploit_maturity'] = None


def set_cvss4_data(vuln_data):
    init_cvss4_data(vuln_data)
    vs4 = vuln_data.pop('cvss4_vector_string', None)
    if vs4:
        try:
            cvss_instance = CVSS4(vs4)
            vuln_data['_cvss4_vector_string'] = vs4
            vuln_data['cvss4_base_score'] = get_base_score(cvss_instance)
            vuln_data['cvss4_base_severity'] = get_severity(cvss_instance, 'B')
            vuln_data['cvss4_attack_vector'] = get_propper_value(cvss_instance, 'AV')
            vuln_data['cvss4_attack_complexity'] = get_propper_value(cvss_instance, 'AC')
            vuln_data['cvss4_attack_requirements'] = get_propper_value(cvss_instance, 'AT')
            vuln_data['cvss4_privileges_required'] = get_propper_value(cvss_instance, 'PR')
            vuln_data['cvss4_user_interaction'] = get_propper_value(cvss_instance, 'UI')
            vuln_data['cvss4_vulnerable_system_confidentiality_impact'] = get_propper_value(cvss_instance, 'VC')
            vuln_data['cvss4_subsequent_system_confidentiality_impact'] = get_propper_value(cvss_instance, 'SC')
            vuln_data['cvss4_vulnerable_system_integrity_impact'] = get_propper_value(cvss_instance, 'VI')
            vuln_data['cvss4_subsequent_system_integrity_impact'] = get_propper_value(cvss_instance, 'SI')
            vuln_data['cvss4_vulnerable_system_availability_impact'] = get_propper_value(cvss_instance, 'VA')
            vuln_data['cvss4_subsequent_system_availability_impact'] = get_propper_value(cvss_instance, 'SA')
            vuln_data['cvss4_safety'] = get_propper_value(cvss_instance, 'S')
            vuln_data['cvss4_automatable'] = get_propper_value(cvss_instance, 'AU')
            vuln_data['cvss4_recovery'] = get_propper_value(cvss_instance, 'R')
            vuln_data['cvss4_value_density'] = get_propper_value(cvss_instance, 'V')
            vuln_data['cvss4_vulnerability_response_effort'] = get_propper_value(cvss_instance, 'RE')
            vuln_data['cvss4_provider_urgency'] = get_propper_value(cvss_instance, 'U')
            vuln_data['cvss4_modified_attack_vector'] = get_propper_value(cvss_instance, 'MAV')
            vuln_data['cvss4_modified_attack_complexity'] = get_propper_value(cvss_instance, 'MAC')
            vuln_data['cvss4_modified_attack_requirements'] = get_propper_value(cvss_instance, 'MAT')
            vuln_data['cvss4_modified_privileges_required'] = get_propper_value(cvss_instance, 'MPR')
            vuln_data['cvss4_modified_user_interaction'] = get_propper_value(cvss_instance, 'MUI')
            vuln_data['cvss4_modified_vulnerable_system_confidentiality_impact'] = get_propper_value(cvss_instance, 'MVC')
            vuln_data['cvss4_modified_subsequent_system_confidentiality_impact'] = get_propper_value(cvss_instance, 'MSC')
            vuln_data['cvss4_modified_vulnerable_system_integrity_impact'] = get_propper_value(cvss_instance, 'MVI')
            vuln_data['cvss4_modified_subsequent_system_integrity_impact'] = get_propper_value(cvss_instance, 'MSI')
            vuln_data['cvss4_modified_vulnerable_system_availability_impact'] = get_propper_value(cvss_instance, 'MVA')
            vuln_data['cvss4_modified_subsequent_system_availability_impact'] = get_propper_value(cvss_instance, 'MSA')
            vuln_data['cvss4_confidentiality_requirement'] = get_propper_value(cvss_instance, 'CR')
            vuln_data['cvss4_integrity_requirement'] = get_propper_value(cvss_instance, 'IR')
            vuln_data['cvss4_availability_requirement'] = get_propper_value(cvss_instance, 'AR')
            vuln_data['cvss4_exploit_maturity'] = get_propper_value(cvss_instance, 'E')
        except Exception as e:
            logger.exception("Could not create cvss4", exc_info=e)


def set_relationships_data(ws: Workspace, vulnerability, command):

    vulnerability.pop('_attachments', {})
    references = vulnerability.pop('refs', [])
    cve_list = vulnerability.pop('cve', [])
    cwe_list = vulnerability.pop('cwe', [])
    policyviolations = vulnerability.pop('policy_violations', [])
    owasp_list = vulnerability.pop('owasp', [])
    credentials_list = vulnerability.pop('credentials', [])

    vuln_sequence_id = vulnerability['id']

    credential_ids = []
    for credential in credentials_list or []:
        credential_data = {
            'username': credential.get('username', ''),
            'password': credential.get('password', ''),
            'endpoint': credential.get('endpoint', '') or '',
            'owned': credential.get('owned', False),
            'leak_date': credential.get('leak_date'),
        }
        _, cred_obj = get_or_create(ws, Credential, credential_data)
        credential_ids.append(cred_obj.id)

    processed_data = {
        vuln_sequence_id: {
            'references': [],
            'command': None,
            'cve_associations': [],
            'owasp_objects': [],
            'cwe_associations': [],
            'policy_violations_associations': [],
            'credential_ids': credential_ids,
            'vuln_data': None
        }
    }

    parsed_cve_list = []
    for cve in cve_list:
        parsed_cve_list += findall(CVE.CVE_PATTERN, cve.upper())
    for parsed_cve in parsed_cve_list:
        cve = create_cve_obj(parsed_cve)
        if cve:
            logger.debug(f"Associating vuln {vuln_sequence_id} with cve {cve.id} ({cve.name})")
            processed_data[vuln_sequence_id]['cve_associations'].append(
                {
                    'vulnerability_id': vuln_sequence_id,
                    'cve_id': cve.id
                }
            )
        else:
            logger.error(f"Could not create CVE {parsed_cve}")

    cmd = _create_command_json(vulnerability['workspace_id'], vuln_sequence_id, command)
    if cmd:
        processed_data[vuln_sequence_id]['command'] = cmd

    for owasp in owasp_list:
        owasp_obj = get_or_create_owasp(owasp)
        if owasp_obj:
            logger.debug(f"Associating vuln {vuln_sequence_id} with owasp {owasp_obj.id} ({owasp_obj.name})")
            processed_data[vuln_sequence_id]['owasp_objects'].append(
                {
                    'vulnerability_id': vuln_sequence_id,
                    'owasp_id': owasp_obj.id
                }
            )

    for reference in references:
        reference['vulnerability_id'] = vuln_sequence_id
        logger.debug(f"Associating vuln {vuln_sequence_id} with reference {reference['name']}")
        processed_data[vuln_sequence_id]['references'].append(reference)

    for cwe in cwe_list:
        cwe_obj = get_or_create_cwe(cwe['name'])
        if cwe_obj:
            processed_data[vuln_sequence_id]['cwe_associations'].append(
                {'vulnerability_id': vuln_sequence_id,
                 'cwe_id': cwe_obj.id
                 }
            )

    for policy in policyviolations:
        policy_obj = create_policy_violation_obj(policy, vulnerability['workspace_id'])
        if policy_obj:
            processed_data[vuln_sequence_id]['policy_violations_associations'].append(
                {
                    'vulnerability_id': vuln_sequence_id,
                    'policy_violation_id': policy_obj.id
                }
            )

    return processed_data


def _create_hostvuln(ws, host, vuln_data, command: dict):
    return _create_vuln(ws, vuln_data, command, host=host)


def _create_servicevuln(ws, service, vuln_data, command: dict):
    return _create_vuln(ws, vuln_data, command, service=service)


class BulkCreateView(GenericWorkspacedView):
    route_base = 'bulk_create'
    schema_class = BulkCreateSchema

    def post(self, workspace_name):
        """
        ---
          tags: ["Bulk"]
          description: Creates all faraday objects in bulk for a workspace
          requestBody:
            required: true
            content:
                application/json:
                    schema: BulkCreateSchema
          responses:
            201:
              description: Created
              content:
                application/json:
                  schema: BulkCreateSchema
            401:
              $ref: "#/components/responses/UnauthorizedError"
            403:
              description: Disabled workspace
            404:
              description: Workspace not found
        """
        agent = None

        if current_user.is_anonymous:
            agent = require_agent_token()
            if not agent.active:
                abort(HTTP_FORBIDDEN, "Agent is not active")
        data = self._parse_data(self._get_schema_instance({}), request)
        json_data = request.json
        workspace = get_workspace(workspace_name)

        if 'execution_id' in data:
            if not workspace:
                abort(HTTP_NOT_FOUND, f"No such workspace: {workspace_name}")

            execution_id = data["execution_id"]

            agent_execution: AgentExecution = AgentExecution.query.filter(
                AgentExecution.id == execution_id
            ).one_or_none()

            # Same response for every case so execution ids can't be probed across workspaces or agents
            if (agent_execution is None
                    or agent_execution.workspace_id != workspace.id
                    or (agent is not None and agent_execution.executor.agent_id != agent.id)):
                logger.warning("Rejected bulk_create for agent execution %s in workspace %s",
                               execution_id, workspace_name)
                abort(HTTP_BAD_REQUEST, "Can not find an agent execution with that id")

            command = agent_execution.command
            if command is None:
                logger.error("Agent execution %s has no command", execution_id)
                abort(HTTP_BAD_REQUEST, "Trying to update a not existent command")

            json_data['command'] = _agent_execution_command(agent_execution, json_data['command'])
            data['command'] = BulkCommandSchema().load(json_data['command'])
            db.session.flush()
        else:
            if current_user.is_anonymous:
                abort(HTTP_BAD_REQUEST, "argument expected: execution_id")

            command = Command(**(data['command']))
            command.workspace = workspace
            db.session.add(command)
            db.session.commit()

        # Store command_id before bulk_create might close the session
        command_id = command.id

        if data['hosts']:
            # Create random file
            chars = ascii_uppercase + digits
            random_prefix = ''.join(choice(chars) for _ in range(30))  # nosec
            json_file = f"{random_prefix}.json"
            file_path = CONST_FARADAY_HOME_PATH / 'uploaded_reports' / json_file
            with file_path.open('w') as output:
                json_dump(json_data, output)
            logger.info(f"Create tmp json file for bulk_create: {file_path}")
            user_id = current_user.id if not current_user.is_anonymous else None
            if faraday_server.celery_enabled:
                from faraday.server.utils.reports_processor import process_report  # pylint: disable=import-outside-toplevel
                process_report(workspace.name,
                               command_id,
                               file_path,
                               None,
                               user_id,
                               False,
                               False,
                               None,
                               None,
                               None)
                logger.info(f"Faraday objects sent to celery in bulk for workspace {workspace}")
            else:
                from faraday.server.utils.reports_processor import REPORTS_QUEUE  # pylint: disable=import-outside-toplevel
                REPORTS_QUEUE.put(
                    (
                        workspace.name,
                        command_id,
                        file_path,
                        None,
                        user_id,
                        False,
                        False,
                        None,
                        None,
                        None
                    )
                )
                logger.info(f"Faraday objects enqueued in bulk for workspace {workspace}")
        elif data['credentials']:
            bulk_create(workspace, command, data, True, True)
        else:
            logger.warning("No hosts parsed in data...")
            logger.warning(data)
            logger.warning(json_data)
            _update_command(command_id, data['command'])
        return jsonify(
            {
                "message": "Created",
                "command_id": command_id
            }
        ), HTTP_CREATED

    post.is_public = True


BulkCreateView.register(bulk_create_api)
