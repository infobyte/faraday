"""
Faraday Penetration Test IDE
Copyright (C) 2026  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""
import pytest

from faraday.server.app import max_content_length
from faraday.server.config import FaradayServerConfigObject, faraday_server

ONE_MB = 1024 * 1024


def test_default_limit_is_one_gigabyte():
    assert FaradayServerConfigObject().max_content_length_mb == 1024


def test_limit_is_read_from_config(monkeypatch):
    monkeypatch.setattr(faraday_server, 'max_content_length_mb', 10)

    assert max_content_length() == 10 * ONE_MB


def test_zero_disables_the_limit(monkeypatch):
    monkeypatch.setattr(faraday_server, 'max_content_length_mb', 0)

    assert max_content_length() is None


def test_app_uses_the_configured_limit(app):
    assert app.config['MAX_CONTENT_LENGTH'] == max_content_length()


@pytest.fixture
def small_request_limit(app, monkeypatch):
    monkeypatch.setitem(app.config, 'MAX_CONTENT_LENGTH', 1024)


@pytest.mark.usefixtures('session', 'small_request_limit')
def test_oversized_login_is_rejected_before_parsing_it(test_client):
    response = test_client.post('/login', data={'email': 'a', 'password': 'x' * 2048})

    assert response.status_code == 413


@pytest.mark.usefixtures('session', 'small_request_limit')
def test_login_within_the_limit_is_processed(test_client):
    response = test_client.post('/login', data={'email': 'a', 'password': 'x'})

    assert response.status_code != 413
