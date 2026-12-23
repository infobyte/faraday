"""
Faraday Penetration Test IDE
Copyright (C) 2026  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information

The client address recorded in the audit log.

By default the server does not trust X-Forwarded-For: the client is the address
of the connection. With `forwarded_for_index = N` it trusts the last N proxies
that appended to that header, as the nginx of generate-nginx-config does.
"""
import logging

import pytest
from flask_security.utils import hash_password
from werkzeug.middleware.proxy_fix import ProxyFix

from faraday.server.config import FaradayServerConfigObject
from tests import factories

USERNAME = 'pablo'
PASSWORD = 'pablo-password'
NGINX_ADDRESS = '127.0.0.1'
CLIENT_ADDRESS = '198.51.100.7'
FORGED_ADDRESS = '203.0.113.77'


@pytest.fixture
def user(session):
    user = factories.UserFactory.create(
        active=True,
        username=USERNAME,
        password=hash_password(PASSWORD),
        roles=['pentester'],
    )
    session.commit()
    return user


@pytest.fixture
def proxy_fix(app):
    layer = app.wsgi_app
    while not isinstance(layer, ProxyFix):
        # Socket.IO wraps the app as `wsgi_app`, other middlewares as `app`
        layer = getattr(layer, 'wsgi_app', None) or layer.app
    return layer


@pytest.fixture
def behind_nginx(proxy_fix, monkeypatch):
    """The server is configured to trust the one proxy in front of it."""
    monkeypatch.setattr(proxy_fix, 'x_for', 1)


@pytest.fixture
def audit_log(caplog):
    # The audit logger does not propagate, so caplog has to listen to it directly
    audit_logger = logging.getLogger('audit')
    audit_logger.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger='audit')
    yield caplog
    audit_logger.removeHandler(caplog.handler)


def _login_through_nginx(test_client, forwarded_for):
    """nginx connects from localhost and appends the client address to X-Forwarded-For."""
    return test_client.post(
        '/login',
        data={'email': USERNAME, 'password': PASSWORD},
        headers=[('X-Forwarded-For', forwarded_for)],
        environ_base={'REMOTE_ADDR': NGINX_ADDRESS},
    )


def _audit_messages(audit_log, event):
    return [record.getMessage() for record in audit_log.records if event in record.getMessage()]


def test_forwarded_for_is_not_trusted_by_default():
    assert FaradayServerConfigObject().forwarded_for_index == 0


def test_the_app_trusts_only_forwarded_for(proxy_fix):
    assert (proxy_fix.x_proto, proxy_fix.x_host, proxy_fix.x_port, proxy_fix.x_prefix) == (0, 0, 0, 0)


@pytest.mark.usefixtures('user')
class TestWithoutTrustedProxies:

    def test_audit_log_ignores_a_forged_forwarded_for(self, test_client, audit_log):
        _login_through_nginx(test_client, FORGED_ADDRESS)

        [message] = _audit_messages(audit_log, 'logged in from IP')
        assert f'from IP [{NGINX_ADDRESS}]' in message
        assert FORGED_ADDRESS not in message


@pytest.mark.usefixtures('user', 'behind_nginx')
class TestBehindATrustedProxy:

    def test_audit_log_records_the_client_address(self, test_client, audit_log):
        _login_through_nginx(test_client, CLIENT_ADDRESS)

        [message] = _audit_messages(audit_log, 'logged in from IP')
        assert f'from IP [{CLIENT_ADDRESS}]' in message

    def test_audit_log_ignores_what_the_client_puts_before_the_proxy(self, test_client, audit_log):
        # The client sends its own X-Forwarded-For and nginx appends the real address
        _login_through_nginx(test_client, f'{FORGED_ADDRESS}, {CLIENT_ADDRESS}')

        [message] = _audit_messages(audit_log, 'logged in from IP')
        assert f'from IP [{CLIENT_ADDRESS}]' in message
        assert FORGED_ADDRESS not in message

    def test_token_request_is_audited_with_the_client_address(self, test_client, audit_log):
        _login_through_nginx(test_client, CLIENT_ADDRESS)

        test_client.get(
            '/v3/token',
            headers=[('X-Forwarded-For', f'{FORGED_ADDRESS}, {CLIENT_ADDRESS}')],
            environ_base={'REMOTE_ADDR': NGINX_ADDRESS},
        )

        [message] = _audit_messages(audit_log, 'requested token from IP')
        assert f'from IP [{CLIENT_ADDRESS}]' in message
