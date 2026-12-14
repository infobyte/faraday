import base64
import pytest
from flask_security.utils import hash_password
import jwt
import time
from flask import current_app
from unittest import mock

from faraday.server.models import User
from tests import factories

from faraday.server.config import FaradayServerConfigObject

mocked_config = FaradayServerConfigObject()


class TestLogin:
    def test_case_bug_with_username(self, test_client, session):
        """
            When the user case does not match the one in database,
            the form is valid but no record was found in the database.
        """

        susan = factories.UserFactory.create(
                active=True,
                username='Susan',
                password=hash_password('pepito'),
                roles=['pentester'])
        session.add(susan)
        session.commit()
        # we use lower case username, but in db is Capitalized
        login_payload = {
            'email': 'Susan',
            'password': 'pepito',
        }
        res = test_client.post('/login', data=login_payload)
        assert res.status_code == 200
        assert 'authentication_token' in res.json['response']['user']

    def test_case_ws_with_valid_authentication_token(self, test_client, session):
        """
            Use of a valid auth token
        """

        alice = factories.UserFactory.create(
                active=True,
                username='alice',
                password=hash_password('passguord'),
                roles=['pentester'])
        session.add(alice)
        session.commit()

        ws = factories.WorkspaceFactory.create(name='wonderland')
        session.add(ws)
        session.commit()

        login_payload = {
            'email': 'alice',
            'password': 'passguord',
        }
        res = test_client.post('/login', data=login_payload)
        assert res.status_code == 200
        assert 'authentication_token' in res.json['response']['user']

        headers = {'Authentication-Token': res.json['response']['user']['authentication_token']}

        ws = test_client.get('/v3/ws/wonderland', headers=headers)
        assert ws.status_code == 200

    def test_case_ws_with_invalid_authentication_token(self, test_client, session):
        """
            Use of an invalid auth token
        """
        # clean cookies make sure test_client has no session
        test_client._cookies.clear()
        secret_key = current_app.config['SECRET_KEY']
        alice = factories.UserFactory.create(
                active=True,
                username='alice',
                password=hash_password('passguord'),
                roles=['pentester'])
        session.add(alice)
        session.commit()

        ws = factories.WorkspaceFactory.create(name='wonderland')
        session.add(ws)
        session.commit()

        iat = int(time.time())
        exp = iat + 43200
        jwt_data = {'user_id': 'invalid_token', 'iat': iat, 'exp': exp}
        token = jwt.encode(jwt_data, current_app.config['SECRET_KEY'], algorithm="HS512")

        headers = {'Authorization': f'Token {token}'}

        ws = test_client.get('/v3/ws/wonderland', headers=headers)
        assert ws.status_code == 401

    @pytest.mark.usefixtures('logged_user')
    def test_retrieve_token_from_api_and_use_it(self, test_client, session):
        res = test_client.get('/v3/token')
        cookies = [cookie.key for cookie in test_client._cookies.values()]
        assert "faraday_session_2" in cookies
        assert res.status_code == 200

        headers = {'Authorization': 'Token ' + res.json}
        ws = factories.WorkspaceFactory.create(name='wonderland')
        session.add(ws)
        session.commit()
        # clean cookies make sure test_client has no session
        test_client._cookies.clear()
        res = test_client.get('/v3/ws/wonderland', headers=headers)
        assert res.status_code == 200
        assert 'Set-Cookie' not in res.headers
        cookies = [cookie.key for cookie in test_client._cookies.values()]
        assert "faraday_session_2" not in cookies

    def test_cant_retrieve_token_unauthenticated(self, test_client):
        # clean cookies make sure test_client has no session
        test_client._cookies.clear()
        res = test_client.get('/v3/token')

        assert res.status_code == 401

    @pytest.mark.usefixtures('logged_user')
    def test_token_expires_after_password_change(self, test_client, session):
        user = User.query.filter_by(username="test").first()
        res = test_client.get('/v3/token')

        assert res.status_code == 200

        headers = {'Authorization': 'Token ' + res.json}

        if user:
            user.password = 'SECRET_VERY_SECRET_PASSWORD_TEST'
        session.add(user)
        session.commit()

        # clean cookies make sure test_client has no session
        test_client._cookies.clear()
        # Flask-Login 0.6.x caches the user in g._login_user (app-context scoped).
        # Clear it so the next request goes through the full token auth flow.
        from flask import g
        if hasattr(g, '_login_user'):
            del g._login_user
        res = test_client.get('/v3/ws', headers=headers)
        assert res.status_code == 401

    def test_null_caracters(self, test_client, session):
        """
            Use of a valid auth token
        """

        alice = factories.UserFactory.create(
                active=True,
                username='asdasd',
                password=hash_password('asdasd'),
                roles=['pentester'])
        session.add(alice)
        session.commit()

        ws = factories.WorkspaceFactory.create(name='wonderland')
        session.add(ws)
        session.commit()

        login_payload = {
            'email': "\x00asd\00asd\0",
            'password': "\x00asd\00asd\0",
        }
        res = test_client.post('/login', data=login_payload)
        # import ipdb; ipdb.set_trace()
        assert res.status_code == 200
        assert 'authentication_token' in res.json['response']['user']

        headers = {'Authentication-Token': res.json['response']['user']['authentication_token']}

        ws = test_client.get('/v3/ws/wonderland', headers=headers)
        assert ws.status_code == 200

    def test_login_remember_me(self, test_client, session):
        """
            When the remember me option is true, flask stores a remember_token
        """
        test_client._cookies.clear()
        susan = factories.UserFactory.create(
                active=True,
                username='susan',
                password=hash_password('pepito'),
                roles=['pentester'])
        session.add(susan)
        session.commit()

        login_payload = {
            'email': 'susan',
            'password': 'pepito',
            'remember': True
        }
        res = test_client.post('/login', data=login_payload)
        assert res.status_code == 200
        cookies = [cookie.key for cookie in test_client._cookies.values()]
        assert "remember_token" in cookies

    def test_login_not_remember_me(self, test_client, session):
        """
            When the remember me option is false, flask dont stores a remember_token
        """

        test_client._cookies.clear()
        susan = factories.UserFactory.create(
                active=True,
                username='susan',
                password=hash_password('pepito'),
                roles=['pentester'])
        session.add(susan)
        session.commit()
        login_payload = {
            'email': 'susan',
            'password': 'pepito',
            'remember': False
        }
        res = test_client.post('/login', data=login_payload)
        assert res.status_code == 200
        cookies = [cookie.key for cookie in test_client._cookies.values()]
        assert "remember_token" not in cookies

    def test_login_without_remember_me(self, test_client, session):
        """
            When the remember me option is missing, flask dont stores a remember_token
        """

        test_client._cookies.clear()
        susan = factories.UserFactory.create(
                active=True,
                username='susan',
                password=hash_password('pepito'),
                roles=['pentester'])
        session.add(susan)
        session.commit()
        login_payload = {
            'email': 'susan',
            'password': 'pepito'
        }
        res = test_client.post('/login', data=login_payload)
        assert res.status_code == 200
        cookies = [cookie.key for cookie in test_client._cookies.values()]
        assert "remember_token" not in cookies

    @pytest.mark.parametrize('session_timeout', [0.8, 1.0, -0.5, 0, 1, 2, 999, -999.0])
    def test_session_timeout_setting(self, test_client, session, session_timeout):
        mocked_config.session_timeout = session_timeout
        with mock.patch('faraday.server.config.faraday_server', mocked_config):
            test_client._cookies.clear()
            alice = factories.UserFactory.create(
                    active=True,
                    username='alice',
                    password=hash_password('passguord'),
                    roles=['admin'])
            session.add(alice)
            session.commit()

            ws = factories.WorkspaceFactory.create(name='wonderland')
            session.add(ws)
            session.commit()

            credentials = b"alice:passguord"
            b64credentials = base64.b64encode(credentials).decode()
            headers = {'Authorization': 'Basic ' + b64credentials}

            response = test_client.get('/v3/ws/wonderland', headers=headers)
            assert response.status_code == 200


class TestForceLogoutOnPasswordChange:
    """A successful password change must invalidate the current session so the
    user is forced to re-authenticate. A failed change must leave it intact."""

    @staticmethod
    def _login(test_client, username, password):
        test_client._cookies.clear()
        res = test_client.post('/login', data={'email': username, 'password': password})
        assert res.status_code == 200
        return res

    @staticmethod
    def _clear_login_cache():
        # Flask-Login 0.6.x caches the user in g._login_user (app-context scoped).
        # Clear it so the next request re-runs the session auth flow.
        from flask import g
        if hasattr(g, '_login_user'):
            del g._login_user

    def _make_user(self, session, username='changer', password='OldPass1!'):
        user = factories.UserFactory.create(
            active=True,
            username=username,
            password=hash_password(password),
            roles=['pentester'])
        session.add(user)
        session.commit()
        return user

    def test_successful_change_invalidates_current_session(self, test_client, session):
        self._make_user(session)
        self._login(test_client, 'changer', 'OldPass1!')

        # sanity: session is authenticated
        self._clear_login_cache()
        assert test_client.get('/v3/ws').status_code == 200

        res = test_client.post('/change', json={
            'password': 'OldPass1!',
            'new_password': 'NewPass1!',
            'new_password_confirm': 'NewPass1!',
        })
        assert res.status_code == 200

        # the old session/cookie must no longer be valid
        self._clear_login_cache()
        assert test_client.get('/v3/ws').status_code == 401

    def test_failed_change_wrong_current_password_keeps_session(self, test_client, session):
        self._make_user(session)
        self._login(test_client, 'changer', 'OldPass1!')

        res = test_client.post('/change', json={
            'password': 'WrongPass1!',
            'new_password': 'NewPass1!',
            'new_password_confirm': 'NewPass1!',
        })
        assert res.status_code == 400

        self._clear_login_cache()
        assert test_client.get('/v3/ws').status_code == 200

    def test_failed_change_weak_new_password_keeps_session(self, test_client, session):
        self._make_user(session)
        self._login(test_client, 'changer', 'OldPass1!')

        res = test_client.post('/change', json={
            'password': 'OldPass1!',
            'new_password': 'weak',
            'new_password_confirm': 'weak',
        })
        assert res.status_code == 400

        self._clear_login_cache()
        assert test_client.get('/v3/ws').status_code == 200

    def test_failed_change_mismatched_confirm_keeps_session(self, test_client, session):
        self._make_user(session)
        self._login(test_client, 'changer', 'OldPass1!')

        res = test_client.post('/change', json={
            'password': 'OldPass1!',
            'new_password': 'NewPass1!',
            'new_password_confirm': 'Different1!',
        })
        assert res.status_code == 400

        self._clear_login_cache()
        assert test_client.get('/v3/ws').status_code == 200
