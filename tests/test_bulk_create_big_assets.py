"""Importing an asset with many vulnerabilities (#8767)."""
from datetime import datetime
from types import SimpleNamespace

import pytest
from flask_sqlalchemy.record_queries import get_recorded_queries

from faraday.server import tasks
from faraday.server.api.modules import bulk_create as bc
from faraday.server.config import faraday_server
from faraday.server.debouncer import get_redis_client
from faraday.server.models import Command, CommandObject, Host, Service, Vulnerability, db


def make_vulns(*names):
    schema = bc.VulnerabilitySchema()
    return [schema.load({'name': name, 'desc': 'desc', 'severity': 'high', 'type': 'Vulnerability'})
            for name in names]


def vuln_names(workspace):
    return sorted(vuln.name for vuln in Vulnerability.query.filter_by(workspace_id=workspace.id))


@pytest.fixture
def command(session, workspace):
    command = Command(workspace=workspace, command='nexpose', tool='nexpose',
                      start_date=datetime.utcnow(), import_source='report')
    db.session.add(command)
    db.session.commit()
    return command


@pytest.fixture
def command_dict(command):
    return {'id': command.id, 'tool': command.tool, 'user': command.user}


@pytest.fixture
def small_batches(monkeypatch):
    monkeypatch.setattr(bc, 'VULNS_BATCH_SIZE', 2)


@pytest.fixture
def fail_second_batch(monkeypatch, small_batches):
    original = bc.insert_vulnerabilities
    calls = []

    def insert_or_fail(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError('boom')
        return original(*args, **kwargs)

    monkeypatch.setattr(bc, 'insert_vulnerabilities', insert_or_fail)


@pytest.fixture
def host_attempts(command):
    """The attempts counter of the host task that imports 10.0.0.1"""
    key = tasks.import_attempts_key('host', command.id, [{'ip': '10.0.0.1'}])
    yield key
    get_redis_client().delete(key)


@pytest.fixture
def report_attempts(command):
    key = tasks.import_attempts_key('report', command.id, [{'ip': '10.0.0.1'}])
    yield key
    get_redis_client().delete(key)


def test_all_vulns_are_created_across_batches(session, workspace, command, command_dict, small_batches):
    result = bc._create_host(workspace, {'ip': '10.0.0.1', 'vulnerabilities': make_vulns(*'abcde')}, command_dict)

    assert vuln_names(workspace) == list('abcde')
    assert (result['created'], result['vulns_failed']) == (5, 0)
    assert CommandObject.query.filter_by(command_id=command.id, object_type='vulnerability').count() == 5


def test_inserted_batches_are_not_kept_in_memory(session, workspace, command_dict, small_batches):
    bc._create_host(workspace, {'ip': '10.0.0.1', 'vulnerabilities': make_vulns(*'abcde')}, command_dict)

    assert not [query for query in get_recorded_queries()
                if query.statement.startswith('INSERT INTO vulnerability ')]


@pytest.mark.parametrize('names', [('a', 'a'), ('a', 'b', 'a')], ids=['same batch', 'different batches'])
def test_repeated_vuln_is_created_once(session, workspace, command_dict, small_batches, names):
    bc._create_host(workspace, {'ip': '10.0.0.1', 'vulnerabilities': make_vulns(*names)}, command_dict)

    assert vuln_names(workspace) == sorted(set(names))


def test_repeated_vuln_keeps_the_references_and_credentials_of_both(session, workspace, command_dict):
    schema = bc.VulnerabilitySchema()
    vuln = {'name': 'a', 'desc': 'desc', 'severity': 'high', 'type': 'Vulnerability'}
    vulns = [schema.load({**vuln,
                          'refs': [{'name': f'ref {user}', 'type': 'other'}],
                          'credentials': [{'username': user, 'password': 'secret'}]})
             for user in ('first', 'second')]

    bc._create_host(workspace, {'ip': '10.0.0.1', 'vulnerabilities': vulns}, command_dict)

    saved = Vulnerability.query.filter_by(workspace_id=workspace.id).one()
    assert sorted(reference.name for reference in saved.refs) == ['ref first', 'ref second']
    assert sorted(credential.username for credential in saved.credentials) == ['first', 'second']


def test_stats_are_recalculated_for_vulns_of_a_failed_batch(session, command, monkeypatch):
    recalculated = []
    monkeypatch.setattr(tasks.calc_vulnerability_stats, 'delay', recalculated.append)
    monkeypatch.setattr('faraday.server.app.get_debouncer', lambda: SimpleNamespace(debounce=lambda *a, **kw: None))

    tasks.on_success_process_report_task([{'created': 0, 'updated': 0, 'vulns_failed': 2, 'host_id': 1}],
                                         command_id=command.id)

    assert recalculated == [1]


@pytest.mark.parametrize('task', [tasks.process_report_task, tasks.create_host_task], ids=['report', 'host'])
def test_import_tasks_are_delivered_again_if_their_child_process_dies(task):
    assert task.acks_late
    assert task.reject_on_worker_lost


def test_repeated_service_vuln_is_created_once(session, workspace, command_dict):
    service = {'name': 'http', 'port': 80, 'protocol': 'tcp', 'status': 'open',
               'vulnerabilities': make_vulns('a', 'a')}

    bc._create_host(workspace, {'ip': '10.0.0.1', 'services': [service]}, command_dict)

    assert Service.query.filter_by(workspace_id=workspace.id).count() == 1
    assert vuln_names(workspace) == ['a']


def test_missing_and_blank_fields_are_the_same_vuln(session, workspace, command_dict):
    schema = bc.BulkVulnerabilityWebSchema()
    web_vuln = {'name': 'a', 'desc': 'desc', 'severity': 'high', 'type': 'VulnerabilityWeb'}
    service = {'name': 'http', 'port': 80, 'protocol': 'tcp', 'status': 'open',
               'vulnerabilities': [schema.load(web_vuln), schema.load({**web_vuln, 'path': ''})]}

    result = bc._create_host(workspace, {'ip': '10.0.0.1', 'services': [service]}, command_dict)

    assert (result['created'], result['vulns_failed']) == (1, 0)


def test_failed_batch_does_not_lose_the_others(session, workspace, command_dict, fail_second_batch):
    result = bc._create_host(workspace, {'ip': '10.0.0.1', 'vulnerabilities': make_vulns(*'abcde')}, command_dict)

    assert vuln_names(workspace) == ['a', 'b', 'e']
    assert (result['created'], result['vulns_failed']) == (3, 2)


@pytest.mark.parametrize('names, created', [(('a', 'bad', 'c', 'd', 'e'), list('acde')),
                                            (('bad', 'bad', 'c'), ['c'])],
                         ids=['one in a batch', 'a whole batch'])
def test_vuln_that_fails_to_be_built_is_the_only_one_lost(session, workspace, command_dict, small_batches,
                                                         names, created):
    vulns = make_vulns(*names)
    for vuln in vulns:
        if vuln['name'] == 'bad':
            vuln['type'] = 'not-a-real-type'

    result = bc._create_host(workspace, {'ip': '10.0.0.1', 'vulnerabilities': vulns}, command_dict)

    assert vuln_names(workspace) == created
    assert (result['created'], result['vulns_failed']) == (len(created), names.count('bad'))


def test_task_with_failed_vulns_warns_on_the_command(session, workspace, command, command_dict, fail_second_batch):
    tasks.create_host_task(workspace.id, command_dict, {'ip': '10.0.0.1', 'vulnerabilities': make_vulns(*'abc')})

    assert reload(command).warnings == tasks.IMPORT_INCOMPLETE_WARNING


def test_chord_error_warns_on_the_command(session, command):
    tasks.on_chord_error(tasks.on_chord_error.request, RuntimeError('worker lost'), command_id=command.id)

    command = reload(command)
    assert command.warnings == tasks.IMPORT_INCOMPLETE_WARNING
    assert command.end_date


def reload(command):
    db.session.expire_all()
    return db.session.get(Command, command.id)


def test_host_task_gives_up_after_too_many_attempts(session, workspace, command, command_dict, host_attempts):
    # An attempt that is killed never gets to clear its count
    get_redis_client().set(host_attempts, tasks.MAX_IMPORT_ATTEMPTS)

    result = tasks.create_host_task(workspace.id, command_dict, {'ip': '10.0.0.1'})

    assert result == {}
    assert Host.query.filter_by(workspace_id=workspace.id).count() == 0
    assert reload(command).warnings == tasks.IMPORT_INCOMPLETE_WARNING


def test_report_task_gives_up_after_too_many_attempts(session, workspace, command, command_dict, report_attempts):
    get_redis_client().set(report_attempts, tasks.MAX_IMPORT_ATTEMPTS)

    tasks.process_report_task(workspace.id, command_dict, [{'ip': '10.0.0.1'}])

    command = reload(command)
    assert command.warnings == tasks.IMPORT_INCOMPLETE_WARNING
    assert command.end_date


def test_finished_task_forgets_its_attempts(session, workspace, command_dict, host_attempts):
    tasks.create_host_task(workspace.id, command_dict, {'ip': '10.0.0.1'})

    assert get_redis_client().get(host_attempts) is None


def test_different_messages_for_the_same_host_count_attempts_apart():
    first = tasks.import_attempts_key('host', 1, [{'ip': '10.0.0.1', 'description': 'first'}])
    second = tasks.import_attempts_key('host', 1, [{'ip': '10.0.0.1', 'description': 'second'}])

    assert first != second


def test_a_host_bigger_than_a_message_is_sent_alone(session, workspace, command, monkeypatch):
    messages = []

    def fake_delay(workspace_id, command_dict, hosts):
        messages.append([host['ip'] for host in hosts])
        return SimpleNamespace(id='task')

    monkeypatch.setattr(bc.process_report_task, 'delay', fake_delay)
    monkeypatch.setattr(faraday_server, 'celery_enabled', True)
    monkeypatch.setattr(faraday_server, 'max_task_message_size', 1)
    data = {'command': {}, 'hosts': [{'ip': '10.0.0.1'}, {'ip': '10.0.0.2'}]}
    monkeypatch.setattr(bc, '_update_command', lambda *args: None)

    bc.bulk_create(workspace, command, data, data_already_deserialized=True)

    assert messages == [['10.0.0.1'], ['10.0.0.2']]


def test_command_api_returns_warnings(test_client, logged_user, session, command):
    tasks.mark_import_incomplete(command.id)

    response = test_client.get(f'/v3/ws/{command.workspace.name}/commands/{command.id}')

    assert response.json['warnings'] == tasks.IMPORT_INCOMPLETE_WARNING
