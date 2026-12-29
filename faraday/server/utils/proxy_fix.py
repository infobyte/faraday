"""
Faraday Penetration Test IDE
Copyright (C) 2026  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""
import logging

from werkzeug.middleware.proxy_fix import ProxyFix

logger = logging.getLogger(__name__)


class CheckedProxyFix(ProxyFix):
    """ProxyFix that warns when there are fewer proxies than `forwarded_for_index` says.

    Every trusted proxy appends one address to X-Forwarded-For, so a request that
    brings fewer addresses than `x_for` did not go through that many proxies:
    the setting is too high, maybe with no proxy at all in front of the server.
    ProxyFix then ignores the header, but the clients can write it themselves and
    choose their own address.

    More addresses than `x_for` are normal (the client may send its own header),
    so that case cannot be told apart from a setting that is too low.

    The warning is logged once per process: requests that reach the server without
    the proxies, such as health checks, would otherwise repeat it on every request.
    """

    def __init__(self, app, **kwargs):
        super().__init__(app, **kwargs)
        self._warned = False

    def __call__(self, environ, start_response):
        if self.x_for and not self._warned:
            self._warn_if_fewer_proxies(environ)
        return super().__call__(environ, start_response)

    def _get_real_value(self, trusted, value):
        """Split the header only on commas.

        Werkzeug also honours quotes, so an unclosed one sent by the client would
        swallow the addresses that the proxies append.
        """
        if not (trusted and value):
            return None
        values = self._split(value)
        return values[-trusted] if len(values) >= trusted else None

    @staticmethod
    def _split(value):
        return [item.strip() for item in value.split(',') if item.strip()]

    def _warn_if_fewer_proxies(self, environ):
        addresses = self._split(environ.get('HTTP_X_FORWARDED_FOR', ''))
        if len(addresses) >= self.x_for:
            return
        self._warned = True
        logger.warning(
            "forwarded_for_index is %s but a request from %s came with %s address(es) in X-Forwarded-For: "
            "there are fewer proxies in front of the server than configured. Set forwarded_for_index to the "
            "number of proxies, or 0 if clients reach the server directly, otherwise they can choose their own "
            "address. This is logged once per process.",
            self.x_for, environ.get('REMOTE_ADDR'), len(addresses),
        )
