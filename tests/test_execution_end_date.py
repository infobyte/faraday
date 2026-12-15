"""
Faraday Penetration Test IDE
Copyright (C) 2026  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""
import datetime
import json

import pytest

from faraday.server.extensions import socketio
from faraday.server.models import AgentExecution
from tests.factories import AgentExecutionFactory, AgentFactory, ExecutorFactory


def join(app, test_client, session, agent, executor):
    token = test_client.post('/v3/agent_websocket_token',
                             headers={"Authorization": f"Agent {agent.token}"}).json['token']
    client = socketio.test_client(app, namespace='/dispatcher')
    # Joining with the agent's executor, otherwise it's deleted along with its executions
    client.emit("join_agent", {"token": token, "executors": [{"executor_name": executor.name, "args": {}}]},
                namespace='/dispatcher')
    return client


@pytest.fixture
def running_execution(session):
    agent = AgentFactory.create(token='run-status-agent')
    executor = ExecutorFactory.create(agent=agent)
    execution = AgentExecutionFactory.create(executor=executor, running=True, successful=None, end_date=None)
    session.commit()
    return execution


@pytest.fixture
def dispatcher(app, test_client, session, running_execution):
    return join(app, test_client, session, running_execution.executor.agent, running_execution.executor)


def report_status(client, execution, **status):
    client.emit("run_status", json.dumps({'execution_ids': [execution.id], **status}), namespace='/dispatcher')


def reload(session, execution):
    session.expire_all()
    return session.get(AgentExecution, execution.id)


class TestRunStatusEndDate:

    @pytest.mark.parametrize('successful', [True, False])
    def test_end_of_run_sets_end_date(self, session, dispatcher, running_execution, successful):
        report_status(dispatcher, running_execution, running=False, successful=successful)

        assert reload(session, running_execution).end_date is not None

    def test_still_running_does_not_set_end_date(self, session, dispatcher, running_execution):
        report_status(dispatcher, running_execution, running=True, message='half way')

        assert reload(session, running_execution).end_date is None

    def test_repeated_end_report_keeps_the_first_end_date(self, session, dispatcher, running_execution):
        report_status(dispatcher, running_execution, running=False, successful=True)
        first_end_date = reload(session, running_execution).end_date

        report_status(dispatcher, running_execution, running=False, successful=True)

        assert reload(session, running_execution).end_date == first_end_date

    def test_agent_disconnection_sets_end_date(self, app, session, test_client, workspace):
        agent = AgentFactory.create(token='end-date-agent')
        executor = ExecutorFactory.create(agent=agent)
        execution = AgentExecutionFactory.create(executor=executor, running=True, successful=None, end_date=None)
        session.commit()
        token = test_client.post('/v3/agent_websocket_token',
                                 headers={"Authorization": f"Agent {agent.token}"}).json['token']
        client = socketio.test_client(app, namespace='/dispatcher')
        # Joining with the agent's executor, otherwise it's deleted along with its executions
        client.emit("join_agent", {"workspace": workspace.name, "token": token,
                                   "executors": [{"executor_name": executor.name, "args": {}}]},
                    namespace='/dispatcher')

        client.disconnect(namespace='/dispatcher')

        assert reload(session, execution).end_date is not None


class TestRunStatusAuthorization:

    def test_an_unauthenticated_client_cannot_change_an_execution(self, app, session, running_execution):
        client = socketio.test_client(app, namespace='/dispatcher')
        original_message = running_execution.message

        report_status(client, running_execution, running=False, successful=True, message='forged')

        execution = reload(session, running_execution)
        assert (execution.running, execution.successful, execution.message, execution.end_date) == \
            (True, None, original_message, None)

    def test_an_agent_cannot_change_an_execution_of_another_agent(self, app, test_client, session,
                                                                   running_execution):
        rogue = AgentFactory.create(token='rogue-agent')
        rogue_executor = ExecutorFactory.create(agent=rogue)
        session.commit()
        client = join(app, test_client, session, rogue, rogue_executor)
        original_message = running_execution.message

        report_status(client, running_execution, running=False, successful=True, message='forged')

        execution = reload(session, running_execution)
        assert (execution.running, execution.message, execution.end_date) == \
            (True, original_message, None)

    def test_only_the_executions_of_the_agent_change_in_a_mixed_report(self, app, test_client, session,
                                                                        dispatcher, running_execution):
        other = AgentExecutionFactory.create(running=True, successful=None, end_date=None)
        session.commit()

        dispatcher.emit("run_status", json.dumps({'execution_ids': [running_execution.id, other.id],
                                                  'running': False, 'successful': True}),
                         namespace='/dispatcher')

        assert reload(session, running_execution).running is False
        assert reload(session, other).running is True

    @pytest.mark.parametrize('execution_ids', ['1', [True], ['1'], {'id': 1}])
    def test_invalid_execution_ids_are_ignored(self, session, dispatcher, running_execution, execution_ids):
        dispatcher.emit("run_status", json.dumps({'execution_ids': execution_ids, 'running': False}),
                        namespace='/dispatcher')

        assert reload(session, running_execution).running is True

    def test_a_malformed_payload_is_ignored(self, session, dispatcher, running_execution):
        dispatcher.emit("run_status", "not json", namespace='/dispatcher')

        assert reload(session, running_execution).running is True


@pytest.mark.usefixtures('logged_user')
class TestAgentExecutionsEndDateApi:

    def test_end_date_is_dumped(self, test_client, session):
        execution = AgentExecutionFactory.create(running=False, successful=True,
                                                 end_date=datetime.datetime(2030, 1, 1, 12, 30))
        session.commit()

        res = test_client.get(f'/v3/agent_executions/{execution.id}')

        assert res.json['end_date'] == '2030-01-01T12:30:00+00:00'

    def test_filter_by_end_date_range(self, test_client, session):
        inside = AgentExecutionFactory.create(running=False, end_date=datetime.datetime(2030, 1, 15))
        outside = AgentExecutionFactory.create(running=False, end_date=datetime.datetime(2030, 3, 1))
        session.commit()
        filters = [{"name": "end_date", "op": ">=", "val": "2030-01-01"},
                   {"name": "end_date", "op": "<=", "val": "2030-01-31"}]

        res = test_client.get(f'/v3/agent_executions/filter?q={json.dumps({"filters": filters})}')

        ids = {row['id'] for row in res.json['rows']}
        assert inside.id in ids
        assert outside.id not in ids
