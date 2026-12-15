"""
Faraday Penetration Test IDE
Copyright (C) 2021  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""

# Standard library imports
import logging
import json
from datetime import datetime, timezone

# Related third party imports
import itsdangerous
from flask import current_app, request
from flask_socketio import Namespace
from sqlalchemy import func

# Local imports
from faraday.server.api.modules.websocket_auth import decode_agent_websocket_token
from faraday.server.models import Workspace, db, Executor, Agent, AgentExecution
from faraday.server.utils.database import get_or_create
from faraday.server.utils.executor_config import finish_request, parse_read_varenvs, valid_request_id

logger = logging.getLogger(__name__)


def update_executors(agent, executors):
    incoming_executor_names = set()
    for raw_executor in executors:
        if 'executor_name' not in raw_executor or 'args' not in raw_executor:
            continue
        executor, _ = get_or_create(
            db.session,
            Executor,
            **{
                'name': raw_executor['executor_name'],
                'agent': agent,
            }
        )

        executor.parameters_metadata = raw_executor['args']
        if raw_executor.get("category"):
            category = raw_executor["category"]
            executor.category = category
        if raw_executor.get("tool"):
            executor.tool = raw_executor["tool"]
        # Dispatchers without remote_config do not announce these fields
        if 'enabled' in raw_executor:
            executor.enabled = bool(raw_executor['enabled'])
        if 'varenvs_set' in raw_executor:
            executor.varenvs_set = parse_varenvs_set(raw_executor['varenvs_set'])
        db.session.add(executor)
        db.session.commit()
        incoming_executor_names.add(raw_executor['executor_name'])

    current_executors = Executor.query.filter(Executor.agent == agent)
    for current_executor in current_executors:
        if current_executor.name not in incoming_executor_names:
            db.session.delete(current_executor)
            db.session.commit()

    return True


def parse_features(raw_features):
    # Dispatchers without feature announcements do not send the field
    if not isinstance(raw_features, list):
        return []
    return [feature for feature in raw_features if isinstance(feature, str)]


def parse_varenvs_set(raw_varenvs_set):
    # Only names are stored, anything else the agent sends is ignored
    if not isinstance(raw_varenvs_set, list):
        return []
    return [name for name in raw_varenvs_set if isinstance(name, str)]


def parse_capabilities(raw_executors):
    if not isinstance(raw_executors, list):
        return None
    return [
        {'repo_name': executor['repo_name'], 'available': executor['available']}
        for executor in raw_executors
        if isinstance(executor, dict)
        and isinstance(executor.get('repo_name'), str)
        and isinstance(executor.get('available'), bool)
    ]


def _load_payload(data):
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            return None
    return data if isinstance(data, dict) else None


def _utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def remove_sid():
    try:
        agents = Agent.query.filter(Agent.sid!=None).all()  # noqa E711
    except Exception as error:
        logger.warning("Could not update agents table. %s", error)
        return
    logger.debug(f"Found {len(agents)} agents connected")
    for agent in agents:
        agent.sid = None
    db.session.commit()


class DispatcherNamespace(Namespace):
    def on_connect(self):
        self.send("Connected to faraday websocket", room=request.sid)

    def on_disconnect(self):
        agent = Agent.query.filter(Agent.sid == request.sid).first()
        if not agent:
            logger.warning("An agent disconnected but id could not be found. SID %s", request.sid)
            return

        # Mark ongoing executions as failed due to disconnection
        db.session.query(AgentExecution).filter(
            AgentExecution.executor_id.in_(
                db.session.query(Executor.id).filter(Executor.agent_id == agent.id)
            ),
            AgentExecution.running.is_(True)
        ).update(
            {
                "running": False,
                "successful": False,
                "message": "Execution terminated due to agent disconnection.",
                "end_date": _utc_now(),
            },
            synchronize_session=False
        )

        agent.sid = None
        db.session.commit()
        logger.info("Disconnecting agent %s with id %s", agent.name, agent.id)

    def on_run_status(self, data):
        # Only a joined agent may report, and only on executions of its own executors
        agent = Agent.query.filter(Agent.sid == request.sid).first()
        if not agent:
            logger.warning("Run status received from an unknown agent. SID %s", request.sid)
            return
        data = _load_payload(data)
        if data is None:
            logger.warning("Invalid run status message from agent %s", agent.id)
            return
        logger.info(data)
        execution_ids = data.get("execution_ids", [])
        if not isinstance(execution_ids, list) or not all(
                isinstance(execution_id, int) and not isinstance(execution_id, bool)
                for execution_id in execution_ids):
            logger.warning("Invalid execution IDs from agent %s", agent.id)
            return
        if not execution_ids:
            logger.error("No execution IDs provided")
            return

        # Prepare values, keeping None if keys are missing
        update_values = {
            "running": data.get("running"),
            "successful": data.get("successful"),
            "message": data.get("message"),
        }

        # Remove keys that are None to avoid updating them
        update_values = {k: v for k, v in update_values.items() if v is not None}

        if not update_values:
            logger.warning("No valid fields to update for execution IDs: %s", execution_ids)
            return

        if update_values.get("running") is False:
            # The run is over. Keep the first end reported if the agent sends it more than once.
            update_values["end_date"] = func.coalesce(AgentExecution.end_date, _utc_now())

        # Update AgentExecution in bulk
        db.session.query(AgentExecution).filter(
            AgentExecution.id.in_(execution_ids),
            AgentExecution.executor_id.in_(
                db.session.query(Executor.id).filter(Executor.agent_id == agent.id)
            ),
        ).update(
            update_values, synchronize_session=False
        )
        db.session.commit()

    def on_agent_capabilities(self, data):
        agent = Agent.query.filter(Agent.sid == request.sid).first()
        if not agent:
            logger.warning("Capabilities received from an unknown agent. SID %s", request.sid)
            return
        data = _load_payload(data)
        capabilities = parse_capabilities(data.get('executors')) if data else None
        if capabilities is None:
            logger.warning("Invalid capabilities message from agent %s", agent.id)
            return
        agent.capabilities = capabilities
        db.session.commit()

    def on_executor_config_status(self, data):
        agent = Agent.query.filter(Agent.sid == request.sid).first()
        if not agent:
            logger.warning("Executor config status received from an unknown agent. SID %s", request.sid)
            return
        data = _load_payload(data)
        # Only these fields are read. The values (varenvs) are only kept for a successful read request
        request_id = data.get('request_id') if data else None
        successful = data.get('successful') if data else None
        if not valid_request_id(request_id) or not isinstance(successful, bool):
            logger.warning("Invalid executor config status from agent %s", agent.id)
            return
        message = data.get('message')
        varenvs = parse_read_varenvs(data.get('varenvs'))
        if not finish_request(agent.id, request_id, successful, message if isinstance(message, str) else '',
                              varenvs):
            logger.warning("Executor config status for an unknown request from agent %s", agent.id)

    def on_join_agent(self, message):
        if 'token' not in message or 'executors' not in message:
            logger.warning("Invalid agent join message")
            self.emit("disconnect", {"reason": "Invalid join agent message"}, room=request.sid)
            return
        with current_app.app_context():
            try:
                agent = decode_agent_websocket_token(message['token'])
                agent.sid = request.sid
                agent.features = parse_features(message.get('features'))
                db.session.commit()
                update_executors(agent, message['executors'])
                logger.info("Agent joined correctly")
                self.send("Agent joined correctly to dispatcher namespace", room=request.sid)
            except ValueError:
                logger.warning('Invalid agent token!')
                self.emit("disconnect", {"reason": "Invalid agent token!"}, room=request.sid)
                return

    def on_leave_agent(self):
        self.disconnect(request.sid, namespace='/dispatcher')

    def on_join_workspace(self, message):
        if 'workspace' not in message or 'token' not in message:
            logger.warning(f'Invalid join workspace message: {message["action"]}')
            self.emit("disconnect", room=request.sid)
            return
        signer = itsdangerous.TimestampSigner(current_app.config['SECRET_KEY'], salt="websocket")
        try:
            workspace_id = signer.unsign(message['token'], max_age=60)
        except itsdangerous.BadData as e:
            self.emit("disconnect", room=request.sid)
            logger.warning(f"Invalid websocket token for workspace {message['workspace']}")
            logger.exception(e)
        else:
            with current_app.app_context():
                workspace = Workspace.query.get(int(workspace_id))
            if workspace.name != message['workspace']:
                logger.warning(f"Trying to join workspace {message['workspace']} "
                               f"with token of workspace {workspace.name}. "
                               f"Rejecting.")
                self.emit("disconnect", room=request.sid)
