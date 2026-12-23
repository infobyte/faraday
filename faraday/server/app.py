"""
Faraday Penetration Test IDE
Copyright (C) 2016  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""
# Standard library imports
from time import time
import datetime
import logging
import os
import re
import string
import sys
from configparser import (
    ConfigParser,
    NoOptionError,
    DuplicateSectionError,
)
from pathlib import Path
from random import SystemRandom


# Related third party imports
import bleach
import flask
import flask_login
import jwt
import pyotp
import requests
from depot.manager import DepotManager
from flask import Flask, session, g, request, after_this_request
from flask_kvsession import KVSessionExtension
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import user_logged_out, user_logged_in
from flask_security import Security, SQLAlchemyUserDatastore, logout_user
from flask_security.forms import LoginForm, ChangePasswordForm
from flask_security.signals import password_changed
from flask_security.utils import (
    _datastore,
    get_message,
    verify_and_update_password,
    verify_hash,
)
from flask_sqlalchemy.record_queries import get_recorded_queries as get_debug_queries
from simplekv.decorator import PrefixDecorator
from simplekv.fs import FilesystemStore
from sqlalchemy.pool import QueuePool
from wtforms import StringField, ValidationError
from wtforms.validators import DataRequired

# Local application imports
import faraday.server.config
import faraday.server.events
from faraday.server.api.modules.swagger import swagger_api
from faraday.server.config import faraday_server
from faraday.server.config import (
    CONST_FARADAY_HOME_PATH,
    LOCAL_CONFIG_FILE,
    copy_default_config_to_local,
)
from faraday.server.extensions import socketio
from faraday.server.models import (
    User,
    Role,
)
from faraday.server.utils.ping import ping_home_background_task

from faraday.server.utils.command import run_failed_command_stats_inline
from faraday.server.utils.reports_processor import reports_manager_background_task
from faraday.server.utils.invalid_chars import remove_null_characters
from faraday.server.utils.proxy_fix import CheckedProxyFix
from faraday.server.utils.logger import LOGGING_HANDLERS
from faraday.server.websockets.dispatcher import remove_sid
from faraday.settings import load_settings
from faraday.server.extensions import celery
from faraday.server.debouncer import Debouncer


logger = logging.getLogger(__name__)

# gevent logging is very verbose, so we mute it
logging.getLogger('geventwebsocket').setLevel(logging.WARNING)
logging.getLogger('geventwebsocket.handler').setLevel(logging.WARNING)

audit_logger = logging.getLogger('audit')

FARADAY_APP = None
DEBOUNCER = None

# Intervals of the periodic tasks emitted by the faraday-beat scheduler.
CLEANUP_STUCK_PIPELINES_INTERVAL = datetime.timedelta(hours=1)
UPDATE_FAILED_COMMAND_STATS_INTERVAL = datetime.timedelta(hours=2)

PASSWORD_REGEX = re.compile(r'^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[~!@#$%^&*_\-+=|(){}\[\]:";\'<>,.?/]).{8,}$')


def setup_storage_path():
    default_path = CONST_FARADAY_HOME_PATH / 'storage'
    if not default_path.exists():
        logger.info(f'Creating directory {default_path}')
        default_path.mkdir()
    config = ConfigParser()
    config.read(faraday.server.config.LOCAL_CONFIG_FILE)
    try:
        config.add_section('storage')
        config.set('storage', 'path', str(default_path))
    except DuplicateSectionError:
        logger.info('Duplicate section storage. skipping.')
    with faraday.server.config.LOCAL_CONFIG_FILE.open('w') as configfile:
        config.write(configfile)

    return default_path


def register_blueprints(app):
    from faraday.server.ui import ui  # pylint: disable=import-outside-toplevel
    from faraday.server.api.modules.info import info_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.commandsrun import commandsrun_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.global_commands import globalcommands_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.activity_feed import activityfeed_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.credentials import credentials_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.hosts_base import host_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.hosts_workspaced import host_workspaced_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.licenses import license_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.services_base import services_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.services_workspaced import services_workspaced_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.session import session_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.vulns_base import vulns_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.vulns_workspaced import vulns_workspaced_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.vulnerability_template import \
        vulnerability_template_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.workspaces import workspace_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.handlers import handlers_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.comments import comment_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.upload_reports import upload_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.websocket_auth import websocket_auth_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.custom_fields import \
        custom_fields_schema_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.agents_schedule import agents_schedule_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.scheduler import schedule_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.agent_auth_token import \
        agent_auth_token_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.agent import agent_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.bulk_create import bulk_create_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.token import token_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.search_filter import searchfilter_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.preferences import preferences_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.export_data import export_data_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.workflow import workflow_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.settings_reports import \
        reports_settings_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.settings_dashboard import \
        dashboard_settings_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.settings_elk import \
        elk_settings_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.settings_query_limits import \
        query_limits_settings_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.agent_execution import agent_execution_api  # pylint:disable=import-outside-toplevel
    from faraday.server.api.modules.whats_new import whats_new_api  # pylint:disable=import-outside-toplevel

    app.register_blueprint(ui)
    app.register_blueprint(commandsrun_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(globalcommands_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(activityfeed_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(credentials_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(host_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(host_workspaced_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(info_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(license_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(services_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(services_workspaced_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(session_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(vulns_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(vulns_workspaced_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(vulnerability_template_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(workspace_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(handlers_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(comment_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(upload_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(websocket_auth_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(custom_fields_schema_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(agent_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(agent_auth_token_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(bulk_create_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(token_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(searchfilter_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(preferences_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(export_data_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(schedule_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(agents_schedule_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(workflow_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(reports_settings_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(dashboard_settings_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(elk_settings_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(swagger_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(query_limits_settings_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(agent_execution_api, url_prefix=app.config['APPLICATION_PREFIX'])
    app.register_blueprint(whats_new_api, url_prefix=app.config['APPLICATION_PREFIX'])


def check_testing_configuration(testing, app):
    if testing:
        app.config['SQLALCHEMY_ECHO'] = False
        app.config['TESTING'] = testing


def register_handlers(app):
    # We are exposing a RESTful API, so don't redirect a user to a login page in
    # case of being unauthorized, raise a 403 error instead
    @app.login_manager.unauthorized_handler
    def unauthorized():  # pylint:disable=unused-variable
        flask.abort(403)

    def verify_token(token):
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS512"])
            user_id = data["user_id"]
            user = User.query.filter_by(fs_uniquifier=user_id).first()
            if not user or not verify_hash(data['validation_check'], user.password):
                logger.warning('Invalid authentication token. token invalid after password change')
                return None
            return user
        except jwt.ExpiredSignatureError:
            return None  # valid token, but expired
        except jwt.InvalidSignatureError:
            return None  # invalid token
        except jwt.InvalidTokenError:
            return None  # malformed / otherwise undecodable token

    @app.login_manager.request_loader
    def load_user_from_request(request):
        if app.config['SECURITY_TOKEN_AUTHENTICATION_HEADER'] in flask.request.headers:
            header = flask.request.headers[app.config['SECURITY_TOKEN_AUTHENTICATION_HEADER']]
            auth_type, token = None, None
            try:
                (auth_type, token) = header.split(None, 1)
            except ValueError:
                logger.warning("Authorization header does not have type")
                flask.abort(401)
            auth_type = auth_type.lower()
            if auth_type == 'token':
                user = verify_token(token)
                if not user:
                    logger.warning('Invalid authentication token.')
                    flask.abort(401)
                else:
                    return user
            elif auth_type == 'agent':
                # Don't handle the agent logic here, do it in another
                # before_request handler
                return None
            elif auth_type == "basic":
                username = flask.request.authorization.get('username', '')
                password = flask.request.authorization.get('password', '')
                user = User.query.filter_by(username=username).first()
                if user and user.verify_and_update_password(password):
                    session["last_access"] = time()
                    return user
            else:
                logger.warning("Invalid authorization type")
                flask.abort(401)

        # finally, return None if both methods did not login the user
        return None

    @app.before_request
    def default_login_required():  # pylint:disable=unused-variable
        view = app.view_functions.get(flask.request.endpoint)

        if flask_login.current_user.is_anonymous and not getattr(view, 'is_public', False) \
                and flask.request.method != 'OPTIONS':
            if flask.request.endpoint not in ('ui.index', 'index', 'static'):
                flask.abort(401)

    @app.before_request
    def load_g_custom_fields():  # pylint:disable=unused-variable
        g.custom_fields = {}

    @app.before_request
    def idle_session_timeout():
        if session:
            limit_timeout = faraday.server.config.faraday_server.idle_session_timeout
            if not limit_timeout:
                return

            last_access = session.get("last_access", None)
            if not last_access:
                logger.warning("last_access session key not set or invalid")
                return

            delta = time() - last_access
            if delta > limit_timeout:
                logger.info("idle session timed out")
                session.destroy()
                KVSessionExtension(app=app).cleanup_sessions(app)
                flask.abort(401, "Idle session timed out.")
            else:
                session["last_access"] = time()

    @app.after_request
    def log_queries_count(response):  # pylint:disable=unused-variable
        if flask.request.method not in ['GET', 'HEAD']:
            # We did most optimizations for read only endpoints
            # TODO migrations: improve optimization and remove this if
            return response
        queries = get_debug_queries()
        max_query_time = max([q.duration for q in queries] or [0])
        if len(queries) > 15:
            logger.warning(f"Too many queries done ({len(queries)}) in endpoint {flask.request.endpoint}. "
                           f"Maximum query time: {max_query_time:.2f}")
        return response


def save_new_secret_key(app):
    if not LOCAL_CONFIG_FILE.exists():
        copy_default_config_to_local()
    config = ConfigParser()
    config.read(LOCAL_CONFIG_FILE)
    rng = SystemRandom()
    secret_key = "".join([rng.choice(string.ascii_letters + string.digits) for _ in range(25)])
    app.config['SECRET_KEY'] = secret_key
    if not config.has_section('faraday_server'):
        config.add_section('faraday_server')
    config.set('faraday_server', 'secret_key', secret_key)
    with open(LOCAL_CONFIG_FILE, 'w', encoding='utf-8') as configfile:
        config.write(configfile)


def save_new_agent_creation_token_secret():
    assert LOCAL_CONFIG_FILE.exists()
    config = ConfigParser()
    config.read(LOCAL_CONFIG_FILE)
    registration_secret = pyotp.random_base32()
    if not config.has_section('faraday_server'):
        config.add_section('faraday_server')
    config.set('faraday_server', 'agent_registration_secret', registration_secret)
    with open(LOCAL_CONFIG_FILE, 'w', encoding='utf-8') as configfile:
        config.write(configfile)
    faraday.server.config.faraday_server.agent_registration_secret = registration_secret


def request_user_ip():
    """Address of the client, for the audit log.

    X-Forwarded-For is never read here: the client can write anything in it. Behind
    the proxies trusted with `forwarded_for_index`, ProxyFix has already put the
    address they report in `remote_addr`.
    """
    return request.remote_addr


def expire_session(app, user):
    logger.debug("Cleanup sessions")
    session.destroy()
    KVSessionExtension(app=app).cleanup_sessions(app)

    user_ip = request_user_ip()
    user_logout_at = datetime.datetime.utcnow()
    audit_logger.info(f"User [{user.username}] logged out from IP [{user_ip}] at [{user_logout_at}]")
    logger.info(f"User [{user.username}] logged out from IP [{user_ip}] at [{user_logout_at}]")


def force_logout_on_password_change(app, user):
    # flask-security rotates fs_uniquifier on a successful change (invalidating
    # every other session and token) but re-logs-in the current one. Tear that
    # session down too so the user must re-authenticate with the new password.
    # Deferred to after_this_request so current_user stays intact while the
    # change view renders its response.
    @after_this_request
    def _logout(response):
        logout_user()
        return response


def user_logged_in_successful(app, user):
    user_agent = request.headers.get('User-Agent')
    if user_agent.startswith('faraday-client/'):
        HOME_URL = "https://portal.faradaysec.com/api/v1/license_check"
        params = {'version': faraday.__version__, 'key': 'white', 'client': user_agent}
        try:
            logger.debug('Send Faraday-Client license_check')
            res = requests.get(HOME_URL, params=params, timeout=1, verify=True)
            logger.debug("Faraday-Client license_check response: %s", res.text)
        except Exception as e:
            logger.warning("Error sending client license_check [%s]", e)
    # cleanup old sessions
    logger.debug("Cleanup sessions")
    KVSessionExtension(app=app).cleanup_sessions(app)

    user_ip = request_user_ip()
    user_login_at = datetime.datetime.utcnow()
    audit_logger.info(f"User [{user.username}] logged in from IP [{user_ip}] at [{user_login_at}]")
    logger.info(f"User [{user.username}] logged in from IP [{user_ip}] at [{user_login_at}]")
    session["last_access"] = time()


def uia_username_mapper(identity):
    return bleach.clean(identity, strip=True)


def get_prefixed_url(app, url):
    if app.config['APPLICATION_PREFIX']:
        return f"{app.config['APPLICATION_PREFIX']}{url}"
    return url


def get_db_application_name():
    # Identifies the process (faraday-server, faraday-worker, faraday-beat...) in pg_stat_activity.
    # PostgreSQL truncates application_name to 63 characters.
    return (os.environ.get('PGAPPNAME') or os.path.basename(sys.argv[0]))[:63]


def max_content_length():
    """Largest request body Flask accepts, in bytes, or None for no limit."""
    limit_mb = faraday.server.config.faraday_server.max_content_length_mb
    return limit_mb * 1024 * 1024 if limit_mb and limit_mb > 0 else None


def get_engine_options(connection_string=None):
    options = {
        'pool_pre_ping': True,
        'poolclass': QueuePool,
        'pool_size': faraday.server.config.database.pool_size,
        'max_overflow': faraday.server.config.database.max_overflow,
        'pool_timeout': faraday.server.config.database.pool_timeout,
        'pool_recycle': faraday.server.config.database.pool_recycle,
    }
    if connection_string and connection_string.startswith('postgresql'):
        options['connect_args'] = {'application_name': get_db_application_name()}
    return options


def create_app(db_connection_string=None, testing=None, register_extensions_flag=True, start_scheduler=False, remove_sids=False):
    logger.debug("Creating new faraday app instance")

    class CustomFlask(Flask):
        SKIP_RULES = [  # These endpoints will be removed for v3
            '/v3/ws/<workspace_name>/hosts/bulk_delete/',
            '/v3/ws/<workspace_name>/vulns/bulk_delete/',
            '/v3/ws/<workspace_id>/change_readonly/',
            '/v3/ws/<workspace_id>/deactivate/',
            '/v3/ws/<workspace_id>/activate/',
        ]

        def add_url_rule(self, rule, endpoint=None, view_func=None, **options):
            # Flask registers views when an application starts
            # do not add view from SKIP_VIEWS
            for rule_ in CustomFlask.SKIP_RULES:
                if rule_ == rule:
                    return
            return super().add_url_rule(rule, endpoint, view_func, **options)

    ui_dir = Path(__file__).parent / 'www'
    app = CustomFlask(__name__, static_folder=ui_dir.as_posix(), static_url_path='/')
    # Only the client address is taken from the proxies, and only from as many as
    # are configured: 0 (the default) keeps the address of the connection.
    app.wsgi_app = CheckedProxyFix(
        app.wsgi_app,
        x_for=faraday.server.config.faraday_server.forwarded_for_index,
        x_proto=0,
        x_host=0,
        x_port=0,
        x_prefix=0,
    )

    @app.errorhandler(404)
    @app.route('/', defaults={'text': ''})
    @app.route('/<path:text>')
    def index(ex=None, text=None):
        """
        Handles 404 errors of paths.
        :param ex: Exception to return.
        :param text: Path captured by the route rules.
        :return: The exception if the path starts with the prefixes, or the default static file.
        """
        prefixes = ('/_api', '/v3', '/socket.io')
        if request.path.startswith(prefixes):
            return ex
        return app.send_static_file('index.html')

    app.config['APPLICATION_PREFIX'] = '/_api' if not testing else ''

    try:
        secret_key = faraday.server.config.faraday_server.secret_key
    except Exception:
        # Now when the config file does not exist it doesn't enter in this
        # condition, but it could happen in the future. TODO check
        save_new_secret_key(app)
    else:
        if secret_key is None:
            # This is what happens now when the config file doesn't exist.
            # TODO check
            save_new_secret_key(app)
        else:
            app.config['SECRET_KEY'] = secret_key

    if faraday.server.config.faraday_server.agent_registration_secret is None:
        save_new_agent_creation_token_secret()

    login_failed_message = ("Invalid username or password", 'error')

    broker_url = None
    parsed_broker_url = faraday.server.config.faraday_server.celery_broker_url.split(":")
    if len(parsed_broker_url) == 1 and parsed_broker_url[0]:
        broker_url = f"redis://{parsed_broker_url[0]}:6379/0"
    elif len(parsed_broker_url) > 1:
        if re.match(r"^rediss?$|^amqps?$", parsed_broker_url[0]):
            broker_url = faraday.server.config.faraday_server.celery_broker_url
        else:
            broker_url = f"redis://{faraday.server.config.faraday_server.celery_broker_url}"

    backend_url = None
    parsed_backend_url = faraday.server.config.faraday_server.celery_backend_url.split(":")
    if len(parsed_backend_url) == 1 and parsed_backend_url[0]:
        # assuming redis
        backend_url = f"redis://{parsed_backend_url[0]}:6379/0"
    elif len(parsed_backend_url) > 1:
        if re.match(r"^rediss?$", parsed_backend_url[0]):
            backend_url = faraday.server.config.faraday_server.celery_backend_url
        else:
            backend_url = f"redis://{faraday.server.config.faraday_server.celery_backend_url}"

    app.config.update({
        'SECURITY_BACKWARDS_COMPAT_AUTH_TOKEN': True,  # nosec B105
        'SECURITY_PASSWORD_SINGLE_HASH': True,  # nosec B105
        'WTF_CSRF_ENABLED': False,
        'SECURITY_USER_IDENTITY_ATTRIBUTES': [{'username': {'mapper': uia_username_mapper}}],
        'SECURITY_URL_PREFIX': app.config['APPLICATION_PREFIX'],
        'SECURITY_POST_LOGIN_VIEW': get_prefixed_url(app, '/session'),
        'SECURITY_POST_CHANGE_VIEW': get_prefixed_url(app, '/change'),
        # 'SECURITY_URL_PREFIX': '/_api',
        # 'SECURITY_POST_LOGIN_VIEW': '/_api/session',
        # 'SECURITY_POST_CHANGE_VIEW': '/_api/change',
        'SECURITY_RESET_PASSWORD_TEMPLATE': '/security/reset.html',  # nosec B105
        'SECURITY_POST_RESET_VIEW': '/',
        'SECURITY_SEND_PASSWORD_RESET_EMAIL': True,  # nosec B105
        # For testing purpose
        'SECURITY_EMAIL_SENDER': "noreply@infobytesec.com",
        'SECURITY_CHANGEABLE': True,
        'SECURITY_SEND_PASSWORD_CHANGE_EMAIL': False,  # nosec B105
        'SECURITY_MSG_USER_DOES_NOT_EXIST': login_failed_message,
        'SECURITY_TOKEN_AUTHENTICATION_HEADER': 'Authorization',  # nosec B105

        # The line bellow should not be necessary because of the
        # CustomLoginForm, but i'll include it anyway.
        'SECURITY_MSG_INVALID_PASSWORD': login_failed_message,

        'MAX_CONTENT_LENGTH': max_content_length(),

        'SESSION_TYPE': 'filesystem',
        'SESSION_FILE_DIR': faraday.server.config.FARADAY_SERVER_SESSIONS_DIR,

        'SQLALCHEMY_TRACK_MODIFICATIONS': False,
        'SQLALCHEMY_RECORD_QUERIES': True,
        # app.config['SQLALCHEMY_ECHO'] = True
        'SECURITY_PASSWORD_SCHEMES': [
            'bcrypt',  # This should be the default value
            # 'des_crypt',
            # 'pbkdf2_sha256',
            # 'pbkdf2_sha512',
            # 'sha256_crypt',
            # 'sha512_crypt',
        ],
        'PERMANENT_SESSION_LIFETIME': datetime.timedelta(
            hours=abs(faraday.server.config.faraday_server.session_timeout or 12.0)),
        'SESSION_COOKIE_NAME': 'faraday_session_2',
        'SESSION_COOKIE_SAMESITE': 'Lax',
        'IMPORTS': ('faraday.server.tasks', ),
        'CELERY_BROKER_URL': broker_url,
        'CELERY_RESULT_BACKEND': backend_url,
        'CELERY_BROKER_BACKEND_TRANSPORT_OPTIONS': {
            'global_keyprefix': '' if not faraday_server.celery_queue_prefix else faraday_server.celery_queue_prefix,
        },
        'CELERY_RESULT_BACKEND_TRANSPORT_OPTIONS': {
            'global_keyprefix': '' if not faraday_server.celery_queue_prefix else faraday_server.celery_queue_prefix,
        },
        # Periodic tasks, emitted by the faraday-beat scheduler.
        'CELERYBEAT_SCHEDULE': {
            'cleanup-stuck-pipelines': {
                'task': 'faraday.server.tasks.cleanup_stuck_pipelines',
                'schedule': CLEANUP_STUCK_PIPELINES_INTERVAL,
            },
            'update-failed-command-stats': {
                'task': 'faraday.server.tasks.update_failed_command_stats',
                'schedule': UPDATE_FAILED_COMMAND_STATS_INTERVAL,
            },
        },
    })

    store = FilesystemStore(app.config['SESSION_FILE_DIR'])
    prefixed_store = PrefixDecorator('sessions_', store)
    KVSessionExtension(prefixed_store, app)
    user_logged_in.connect(user_logged_in_successful, app)
    user_logged_out.connect(expire_session, app)
    password_changed.connect(force_logout_on_password_change, app)

    storage_path = faraday.server.config.storage.path
    if not storage_path:
        logger.warning('No storage section or path in the .faraday/config/server.ini. '
                       'Setting the default value to .faraday/storage')
        storage_path = setup_storage_path()

    if not DepotManager.get('default'):
        if testing:
            DepotManager.configure('default', {
                'depot.storage_path': '/tmp'  # nosec
            })
        else:
            DepotManager.configure('default', {
                'depot.storage_path': storage_path
            })
    app.config['SQLALCHEMY_ECHO'] = 'FARADAY_LOG_QUERY' in os.environ
    check_testing_configuration(testing, app)

    _db_configured = False
    try:
        app.config['SQLALCHEMY_DATABASE_URI'] = db_connection_string or \
                                                faraday.server.config.database.connection_string.strip("'")
        _db_configured = True
    except AttributeError:
        logger.info(
            'Missing [database] section on server.ini. Please configure the database before running the server.')
    except NoOptionError:
        logger.info('Missing connection_string on [database] section on server.ini. '
                    'Please configure the database before running the server.')
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = get_engine_options(app.config.get('SQLALCHEMY_DATABASE_URI'))

    from faraday.server.models import db, register_sqlite_isolation_events  # pylint:disable=import-outside-toplevel
    db.init_app(app)
    if _db_configured:
        with app.app_context():
            register_sqlite_isolation_events(db.engine)
    # Session(app)

    # Setup Flask-Security
    app.user_datastore = SQLAlchemyUserDatastore(
        db,
        user_model=User,
        role_model=Role)

    from faraday.server.api.modules.agent import agent_creation_api  # pylint: disable=import-outside-toplevel

    app.limiter = Limiter(
        app=app,
        key_func=get_remote_address,
        default_limits=[]
    )
    if not testing:
        app.limiter.limit(faraday.server.config.limiter_config.login_limit)(agent_creation_api)

    app.register_blueprint(agent_creation_api)

    Security(app, app.user_datastore, login_form=CustomLoginForm, change_password_form=CustomChangePasswordForm)
    # Make API endpoints require a login user by default. Based on
    # https://stackoverflow.com/questions/13428708/best-way-to-make-flask-logins-login-required-the-default

    app.view_functions['security.login'].is_public = True
    app.view_functions['security.logout'].is_public = True
    app.debug = faraday.server.config.is_debug_mode()
    minify_json_output(app)

    for handler in LOGGING_HANDLERS:
        app.logger.addHandler(handler)
    app.logger.propagate = False
    register_blueprints(app)
    register_handlers(app)
    app.view_functions['agent_api.AgentView:post'].is_public = True

    # Remove agents that where registered
    if not testing and remove_sids:
        with app.app_context():
            remove_sid()

    if register_extensions_flag and not register_extensions(app):
        return

    load_settings()

    if not testing and start_scheduler:
        from faraday.server.threads.crontab import CronTab  # pylint: disable=import-outside-toplevel
        agents_crontab = CronTab(app=app)
        agents_crontab.start()

        if not faraday.server.config.faraday_server.celery_enabled:
            run_failed_command_stats_inline(app)
    return app


def get_app(db_connection_string=None, testing=None, register_extensions_flag=True, start_scheduler=False, remove_sids=False):
    logger.debug("Calling get_app")
    global FARADAY_APP  # pylint: disable=W0603
    if not FARADAY_APP:
        FARADAY_APP = create_app(db_connection_string=db_connection_string,
                                 testing=testing,
                                 register_extensions_flag=register_extensions_flag,
                                 start_scheduler=start_scheduler,
                                 remove_sids=remove_sids)
    return FARADAY_APP


def get_debouncer():
    global DEBOUNCER  # pylint: disable=W0603
    if not DEBOUNCER:
        DEBOUNCER = Debouncer(wait=10)
    return DEBOUNCER


def register_extensions(app):
    from faraday.server.websockets.dispatcher import DispatcherNamespace  # pylint: disable=import-outside-toplevel
    socketio.init_app(app, ping_interval=faraday_server.socketio_ping_interval,
                      ping_timeout=faraday_server.socketio_ping_timeout,
                      logger=faraday_server.socketio_logger,
                      # Engine.IO logs the payload of every packet, secrets included: never enable it
                      engineio_logger=False)
    socketio.on_namespace(DispatcherNamespace("/dispatcher"))

    if faraday.server.config.faraday_server.celery_enabled:
        logger.info("Celery is enabled ...")
        logger.info("Checking celery configuration ...")
        if not faraday.server.config.faraday_server.celery_broker_url:
            logger.error("No broker configuration found. Please add `celery_broker_url` to your server.ini...")
            sys.exit()
        if not faraday.server.config.faraday_server.celery_backend_url:
            logger.error("No backend configuration found. Please add `celery_backend_url` to your server.ini...")
            sys.exit()
        celery.init_app(app)
    else:
        # TODO: link to documentation with howto enable celery
        logger.info("Celery not enabled ...")
        logger.info("Starting reports processor background task ...")
        socketio.start_background_task(reports_manager_background_task)
    socketio.start_background_task(ping_home_background_task)

    return True


def minify_json_output(app):
    # Flask 2.3+: configure the JSONProvider instead of subclassing JSONEncoder.
    app.json.compact = True
    app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False


class CustomLoginForm(LoginForm):
    """A login form that does shows the same error when the username
    or the password is invalid.

    The builtin form of flask_security generates different messages
    so it is possible for an attacker to enumerate usernames
    """

    # Override parent EmailField — Faraday logs in by username, not email.
    email = StringField('Email', validators=[DataRequired()])

    def validate(self, extra_validators=None):

        user_ip = request_user_ip()
        time_now = datetime.datetime.utcnow()

        # Use super of LoginForm, not super of CustomLoginForm, since I
        # want to skip the LoginForm validate logic
        if not super(LoginForm, self).validate(extra_validators=extra_validators):
            audit_logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}]")
            logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}]")
            return False
        self.email.data = remove_null_characters(self.email.data)

        self.user = _datastore.find_user(username=self.email.data)

        if self.user is None:
            audit_logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                                 f"Reason: [Invalid Username]")
            logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                           f"Reason: [Invalid Username]")
            self.email.errors.append(get_message('USER_DOES_NOT_EXIST')[0])
            return False

        self.user.password = remove_null_characters(self.user.password)
        if not self.user.password:
            audit_logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                                 f"Reason: [Invalid Password]")
            logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                           f"Reason: [Invalid Password]")
            self.email.errors.append(get_message('USER_DOES_NOT_EXIST')[0])
            return False
        self.password.data = remove_null_characters(self.password.data)
        if not verify_and_update_password(self.password.data, self.user):
            audit_logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                                 f"Reason: [Invalid Password]")
            logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                           f"Reason: [Invalid Password]")
            self.email.errors.append(get_message('USER_DOES_NOT_EXIST')[0])
            return False
        # if requires_confirmation(self.user):
        #     self.email.errors.append(get_message('CONFIRMATION_REQUIRED')[0])
        #     return False
        if not self.user.is_active:
            audit_logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                                 f"Reason: [Disabled Account]")
            logger.warning(f"Invalid Login - User [{self.email.data}] from IP [{user_ip}] at [{time_now}] - "
                           f"Reason: [Disabled Account]")
            self.email.errors.append(get_message('DISABLED_ACCOUNT')[0])
            return False
        return True


class CustomChangePasswordForm(ChangePasswordForm):
    def validate_new_password(self, field):
        password = field.data or ""
        if not PASSWORD_REGEX.match(password):
            raise ValidationError("Password must be at least 8 characters long and contain at "
                                  "least one uppercase letter, one lowercase letter, one number,"
                                  "and one special character.")
