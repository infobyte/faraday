"""Paginated vuln listings pick the page's ids first and only load those rows.

Building every skipped row (joins plus the correlated subqueries behind
creator_command_id, creator_command_tool, target_host_ip and target_host_os)
made deep pages take seconds.
"""
import json
from contextlib import contextmanager
from datetime import datetime

import pytest
from sqlalchemy import event

from faraday.server.models import db
from tests.factories import VulnerabilityFactory

pytestmark = pytest.mark.usefixtures('logged_user')


@contextmanager
def capture_sql():
    statements = []

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(db.engine, 'before_cursor_execute', before_cursor_execute)
    try:
        yield statements
    finally:
        event.remove(db.engine, 'before_cursor_execute', before_cursor_execute)


def paged_statements(statements):
    return [statement for statement in statements
            if 'FROM vulnerability' in statement and 'OFFSET' in statement]


def index_url(workspace, **params):
    query = '&'.join(f'{key}={value}' for key, value in params.items())
    return f'/v3/ws/{workspace.name}/vulns?{query}'


def filter_url(workspace, **q):
    return f'/v3/ws/{workspace.name}/vulns/filter?q={json.dumps(q)}'


def ids_of(response):
    return [row['id'] for row in response.json['vulnerabilities']]


def names_of(response):
    return [row['value']['name'] for row in response.json['vulnerabilities']]


@pytest.fixture
def tied_vulns(session, workspace):
    # Same value in every default sort column: only the id can break the tie
    vulns = VulnerabilityFactory.create_batch(
        5, workspace=workspace, confirmed=False, severity='high', create_date=datetime(2026, 1, 1),
    )
    session.commit()
    return vulns


@pytest.fixture
def named_vulns(session, workspace):
    vulns = [VulnerabilityFactory.create(workspace=workspace, name=name) for name in ('b', 'c', 'a')]
    session.commit()
    return vulns


class TestIndexPagination:

    def test_paged_query_does_not_compute_heavy_columns(self, test_client, workspace, tied_vulns):
        with capture_sql() as statements:
            res = test_client.get(index_url(workspace, page=2, page_size=2))

        assert res.status_code == 200
        paged = paged_statements(statements)
        assert paged
        assert not [statement for statement in paged if 'command_object' in statement]

    def test_pages_return_every_vuln_once(self, test_client, workspace, tied_vulns):
        seen = []
        for page in (1, 2, 3):
            seen += ids_of(test_client.get(index_url(workspace, page=page, page_size=2)))

        assert sorted(seen) == sorted(vuln.id for vuln in tied_vulns)

    def test_page_keeps_requested_order(self, test_client, workspace, named_vulns):
        first = test_client.get(index_url(workspace, page=1, page_size=2, sort='name', sort_dir='asc'))
        second = test_client.get(index_url(workspace, page=2, page_size=2, sort='name', sort_dir='asc'))

        assert names_of(first) + names_of(second) == ['a', 'b', 'c']

    def test_count_is_the_total(self, test_client, workspace, tied_vulns):
        res = test_client.get(index_url(workspace, page=1, page_size=2))

        assert res.json['count'] == len(tied_vulns)


class TestFilterPagination:

    def test_paged_query_does_not_compute_heavy_columns(self, test_client, workspace, tied_vulns):
        with capture_sql() as statements:
            res = test_client.get(filter_url(workspace, offset=2, limit=2))

        assert res.status_code == 200
        paged = paged_statements(statements)
        assert paged
        assert not [statement for statement in paged if 'command_object' in statement]

    def test_pages_return_every_vuln_once(self, test_client, workspace, tied_vulns):
        seen = []
        for offset in (0, 2, 4):
            seen += ids_of(test_client.get(filter_url(workspace, offset=offset, limit=2)))

        assert sorted(seen) == sorted(vuln.id for vuln in tied_vulns)

    def test_page_keeps_requested_order(self, test_client, workspace, named_vulns):
        order_by = [{'field': 'name', 'direction': 'desc'}]
        first = test_client.get(filter_url(workspace, offset=0, limit=2, order_by=order_by))
        second = test_client.get(filter_url(workspace, offset=2, limit=2, order_by=order_by))

        assert names_of(first) + names_of(second) == ['c', 'b', 'a']

    def test_count_is_the_total(self, test_client, workspace, tied_vulns):
        res = test_client.get(filter_url(workspace, offset=0, limit=2))

        assert res.json['count'] == len(tied_vulns)

    @pytest.mark.parametrize('page', [{'offset': -1, 'limit': 2}, {'offset': 0, 'limit': -1}])
    def test_negative_page_is_a_bad_request(self, test_client, workspace, tied_vulns, page):
        res = test_client.get(filter_url(workspace, **page))

        assert res.status_code == 400
