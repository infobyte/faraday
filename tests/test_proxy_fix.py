"""
Faraday Penetration Test IDE
Copyright (C) 2026  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""
import logging

import pytest
from werkzeug.test import EnvironBuilder

from faraday.server.utils.proxy_fix import CheckedProxyFix

CONNECTION_ADDRESS = '10.0.0.5'


def _wsgi_app(environ, start_response):
    start_response('200 OK', [])
    return [environ['REMOTE_ADDR'].encode()]


def _request(middleware, forwarded_for=None):
    headers = {'X-Forwarded-For': forwarded_for} if forwarded_for is not None else {}
    environ = EnvironBuilder(headers=headers, environ_base={'REMOTE_ADDR': CONNECTION_ADDRESS}).get_environ()
    return b''.join(middleware(environ, lambda status, headers: None)).decode()


@pytest.fixture
def warnings_logged(caplog):
    caplog.set_level(logging.WARNING, logger='faraday.server.utils.proxy_fix')
    return lambda: [record for record in caplog.records if 'forwarded_for_index' in record.getMessage()]


def test_no_warning_when_every_proxy_appended_its_address(warnings_logged):
    middleware = CheckedProxyFix(_wsgi_app, x_for=2)

    _request(middleware, '198.51.100.7, 10.251.79.34')

    assert warnings_logged() == []


def test_no_warning_when_the_client_sent_its_own_header(warnings_logged):
    middleware = CheckedProxyFix(_wsgi_app, x_for=1)

    _request(middleware, '203.0.113.77, 198.51.100.7')

    assert warnings_logged() == []


def test_no_warning_when_no_proxy_is_trusted(warnings_logged):
    middleware = CheckedProxyFix(_wsgi_app, x_for=0)

    _request(middleware)

    assert warnings_logged() == []


def test_warns_when_a_request_comes_without_the_header(warnings_logged):
    middleware = CheckedProxyFix(_wsgi_app, x_for=1)

    _request(middleware)

    [warning] = warnings_logged()
    assert 'forwarded_for_index is 1' in warning.getMessage()
    assert CONNECTION_ADDRESS in warning.getMessage()


def test_warns_when_fewer_proxies_appended_than_configured(warnings_logged):
    middleware = CheckedProxyFix(_wsgi_app, x_for=2)

    _request(middleware, '198.51.100.7')

    [warning] = warnings_logged()
    assert 'came with 1 address(es)' in warning.getMessage()


def test_warns_once_per_process(warnings_logged):
    middleware = CheckedProxyFix(_wsgi_app, x_for=1)

    _request(middleware)
    _request(middleware)

    assert len(warnings_logged()) == 1


@pytest.mark.parametrize('proxies, forwarded_for', [
    (1, '"9.9.9.9, 198.51.100.7'),
    (2, '1.2.3.4, "x, 198.51.100.7, 10.251.79.34'),
])
def test_an_unclosed_quote_does_not_hide_what_the_proxies_appended(proxies, forwarded_for):
    middleware = CheckedProxyFix(_wsgi_app, x_for=proxies)

    assert _request(middleware, forwarded_for) == '198.51.100.7'


def test_the_connection_address_is_kept_when_the_header_is_short():
    middleware = CheckedProxyFix(_wsgi_app, x_for=2)

    assert _request(middleware, '198.51.100.7') == CONNECTION_ADDRESS
