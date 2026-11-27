"""
Faraday Penetration Test IDE
Copyright (C) 2016  Infobyte LLC (https://faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""
import logging
import operator
import secrets
import string
import time
import warnings

# Silence noisy SQLAlchemy 2.0 mapper-configuration warnings about overlapping
# FK paths in legacy relationships (e.g. Host.commands / Command.command_objects,
# Service.host / Host.services, polymorphic Vulnerability.service, plus the
# many association tables under VulnerabilityGeneric / VulnerabilityTemplate).
# These are pre-existing patterns that work correctly at runtime; properly
# silencing each one with ``overlaps=`` is tracked as a separate cleanup.
# Must be registered before any ORM model is imported so configure_mappers
# (triggered by the post-class ``aliased(Host)`` calls below) doesn't surface
# them.
from sqlalchemy.exc import SAWarning  # noqa: E402
warnings.filterwarnings(
    "ignore",
    category=SAWarning,
    message=r"relationship '.*' will copy column .* to column .*",
)
from datetime import datetime, timedelta, date
from functools import partial
from random import SystemRandom
from typing import Callable

import cvss
import dateutil
import jwt
from croniter import CroniterError
from depot.fields.sqlalchemy import UploadedFileField
from flask import (
    current_app as app,
)
from flask_security import UserMixin, RoleMixin
from flask_security.utils import hash_data
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Table,
    Date,
    Time,
    and_,
    case as alchemy_case,
    event,
    literal,
    func,
    Index,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import select, text, table
from sqlalchemy.sql.expression import asc, case, join
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.ext.associationproxy import association_proxy, _AssociationSet
from sqlalchemy.ext.declarative import declared_attr
from sqlalchemy.orm import (
    aliased,
    backref,
    column_property,
    query_expression,
    with_expression,
    relationship,
    undefer,
    joinedload,
)
from sqlalchemy.schema import DDL
from flask_sqlalchemy import SQLAlchemy

from faraday.server.config import faraday_server
from faraday.server.fields import JSONType, FaradayUploadedFile
from faraday.server.utils.cvss import (
    get_propper_value,
    get_severity,
    get_base_score,
    get_temporal_score,
    get_environmental_score,
    get_exploitability_score,
    get_impact_score
)
from faraday.server.utils.database import (
    BooleanToIntColumn,
    get_object_type_for,
    is_unique_constraint_violation,
)
from faraday.server.utils.schedules import (
    ONCE_GRACE_PERIOD,
    SCHEDULE_TYPE_CRON,
    SCHEDULE_TYPE_ONCE,
    SCHEDULE_TYPES,
    next_cron_run,
    to_aware,
)

logger = logging.getLogger(__name__)

NonBlankColumn = partial(Column, nullable=False,
                         info={'allow_blank': False})

BlankColumn = partial(Column, nullable=False,
                      info={'allow_blank': True},
                      default='')

OBJECT_TYPES = [
    'vulnerability',
    'host',
    'credential',
    'service',
    'source_code',
    'comment',
    'executive_report',
    'workspace',
    'project_task',
    'user',
    'executivereport',
    'agent',
    'agentexecution',
    'command',
    'report_logo',
    'task',
    'report_template',
    'template_logo',
    'ws_sum_report',
]

REFERENCE_TYPES = [
    'exploit',
    'patch',
    'other',
]

COMMENT_TYPES = [
    'system',
    'user'
]

NOTIFICATION_METHODS = [
    'mail',
    'webhook',
    'websocket'
]

LDAP_TYPE = 'ldap'
LOCAL_TYPE = 'local'
SAML_TYPE = 'saml'


db = SQLAlchemy(session_options={"join_transaction_mode": "create_savepoint"})


def register_sqlite_isolation_events(engine):
    """SQLite needs special handling for nested transactions / savepoints.

    See https://docs.sqlalchemy.org/en/20/dialects/sqlite.html#serializable-isolation-savepoints-transactional-ddl
    Also enables case-sensitive LIKE (SQLite is case-insensitive by default).
    """
    if engine.url.get_backend_name() != "sqlite":
        return

    @event.listens_for(engine, "connect")
    def do_connect(dbapi_connection, connection_record):  # pylint:disable=unused-variable
        # disable pysqlite's emitting of the BEGIN statement entirely.
        # also stops it from emitting COMMIT before any DDL.
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA case_sensitive_like=true")
        cursor.close()

    @event.listens_for(engine, "begin")
    def do_begin(conn):  # pylint:disable=unused-variable
        # emit our own BEGIN
        conn.exec_driver_sql("BEGIN")


def _last_run_agent_date():
    local_agent_query = (
        select(text('executor.last_run'))
        .select_from(
            table('executor').join(AgentExecution, text('executor.id = agent_execution.executor_id'))
        )
        .where(text('executor.last_run is not null and agent_execution.workspace_id = workspace.id'))
        .order_by(AgentExecution.create_date.desc())
        .limit(1)
        .scalar_subquery()
    )

    cloud_agent_query = (
        select(func.max(text('cloud_agent_execution.last_run')))
        .select_from(table('cloud_agent_execution'))
        .where(text('cloud_agent_execution.workspace_id = workspace.id'))
        .scalar_subquery()
    )

    return func.greatest(local_agent_query, cloud_agent_query)


def _make_generic_count_property(parent_table, children_table, where=None, use_column_property=True):
    """Make a deferred by default column property that counts the
    amount of children of some parent object"""
    children_id_field = f'{children_table}.id'
    parent_id_field = f'{parent_table}.id'
    children_rel_field = f'{children_table}.{parent_table}_id'
    query = (select(func.count(text(children_id_field))).
             select_from(table(children_table)).
             where(text(f'{children_rel_field} = {parent_id_field}')))
    if where is not None:
        query = query.where(where)
    query = query.scalar_subquery()
    if use_column_property:
        return column_property(query, deferred=True)
    return query


def _make_command_created_related_object():
    query = select(BooleanToIntColumn("(count(*) = 0)"))
    query = query.select_from(text('command_object as command_object_inner'))
    where_expr = " command_object_inner.create_date < command_object.create_date and " \
                 " (command_object_inner.object_id = command_object.object_id and " \
                 " command_object_inner.object_type = command_object.object_type) and " \
                 " command_object_inner.workspace_id = command_object.workspace_id "
    query = query.where(text(where_expr)).scalar_subquery()
    return column_property(
        query,
    )


def _make_vuln_count_property(type_=None, confirmed=None, use_column_property=True,
                              extra_query=None, get_hosts_vulns=False):
    from_clause = table('vulnerability')
    if get_hosts_vulns:
        from_clause = from_clause.join(
            table("service"), text("vulnerability.service_id = service.id"),
            isouter=True
        )

    query = (select(func.count(text('distinct(vulnerability.id)'))).
             select_from(from_clause)
             )
    if get_hosts_vulns:
        query = query.where(text('(vulnerability.host_id = host.id OR host.id = service.host_id)'))
    else:
        query = query.where(text('vulnerability.workspace_id = workspace.id'))

    if type_:
        # Don't do queries using this style!
        # This can cause SQL injection vulnerabilities
        # In this case type_ is supplied from a whitelist so this is safe
        query = query.where(text(f"vulnerability.type = '{type_}'"))
    if confirmed:
        if db.engine.dialect.name == 'sqlite':
            # SQLite has no "true" expression, we have to use the integer 1
            # instead
            query = query.where(text("vulnerability.confirmed = 1"))
        elif db.engine.dialect.name == 'postgresql':
            # I suppose that we're using PostgreSQL, that can't compare
            # booleans with integers
            query = query.where(text("vulnerability.confirmed = true"))
    elif confirmed is False:
        if db.engine.dialect.name == 'sqlite':
            # SQLite has no "true" expression, we have to use the integer 1
            # instead
            query = query.where(text("vulnerability.confirmed = 0"))
        elif db.engine.dialect.name == 'postgresql':
            # I suppose that we're using PostgreSQL, that can't compare
            # booleans with integers
            query = query.where(text("vulnerability.confirmed = false"))

    if extra_query:
        query = query.where(text(extra_query))
    query = query.scalar_subquery()
    if use_column_property:
        return column_property(query, deferred=True)
    else:
        return query


def count_vulnerability_severities(query: str,
                                   model: db.Model,
                                   confirmed: bool = None,
                                   all_severities: bool = False,
                                   critical: bool = False,
                                   informational: bool = False,
                                   high: bool = False,
                                   medium: bool = False,
                                   low: bool = False,
                                   unclassified: bool = False,
                                   host_vulns: bool = False,
                                   only_opened: bool = False):
    """
    We assume that vulnerability_SEVERITYNAME_count attr exists in the model passed by param
    :param query: Alchemy query to append options
    :param model: model class
    :param only_opened: Only risk-accepted, open and re-opened vulns with those status will be counted
    :param confirmed: if vuln is confirmed or not
    :param all_severities: All severities will be counted
    :param critical: Critical severities will be counted if True
    :param informational: Informational severities will be counted if True
    :param high: High severities will be counted if True
    :param medium: Medium severities will be counted if True
    :param low: Low severities will be counted if True
    :param unclassified: Unclassified severities will be counted  if True
    :param host_vulns: Hosts will be counted  if True
    :return: Query with options added
    """

    severities = {
        'informational': all_severities or informational,
        'critical': all_severities or critical,
        'high': all_severities or high,
        'medium': all_severities or medium,
        'low': all_severities or low,
        'unclassified': all_severities or unclassified
    }

    extra_query = None
    if only_opened:
        extra_query = "status != 'closed'"

    for severity_name, filter_severity in severities.items():
        if filter_severity:
            _extra_query = f"{extra_query} AND severity = '{severity_name}'" \
                if extra_query else f"severity = '{severity_name}'"
            query = query.options(
                with_expression(
                    getattr(model, f'vulnerability_{severity_name}_count'),
                    _make_vuln_count_property(None,
                                              extra_query=_extra_query,
                                              use_column_property=False,
                                              get_hosts_vulns=host_vulns,
                                              confirmed=confirmed)
                )
            )
    return query


def _make_vuln_generic_count_by_severity(severity):
    assert severity in ['critical', 'high', 'medium', 'low', 'informational', 'unclassified']

    vuln_count = (
        select(func.count(text('vulnerability.id'))).
        select_from(text('vulnerability')).
        where(text(f'vulnerability.host_id = host.id and vulnerability.severity = \'{severity}\'')).
        scalar_subquery()
    )

    vuln_web_count = (
        select(func.count(text('vulnerability.id'))).
        select_from(text('vulnerability, service')).
        where(text('(vulnerability.service_id = service.id and '
                   f'service.host_id = host.id) and vulnerability.severity = \'{severity}\'')).
        scalar_subquery()
    )

    vulnerability_generic_count = column_property(
        vuln_count + vuln_web_count,
        deferred=True
    )

    return vulnerability_generic_count


class DatabaseMetadata(db.Model):
    __tablename__ = 'db_metadata'
    id = Column(Integer, primary_key=True)
    option = Column(String(250), nullable=False)
    value = Column(String(250), nullable=False)


class Metadata(db.Model):
    __abstract__ = True

    @declared_attr
    def creator_id(self):
        return Column(
            Integer,
            ForeignKey('faraday_user.id', ondelete="SET NULL"),
            nullable=True)

    @declared_attr
    def creator(self):
        return relationship('User', foreign_keys=[self.creator_id])

    @declared_attr
    def update_user_id(self):
        return Column(
            Integer,
            ForeignKey('faraday_user.id', ondelete="SET NULL"),
            nullable=True)

    @declared_attr
    def update_user(self):
        return relationship('User', foreign_keys=[self.update_user_id])

    create_date = Column(DateTime, default=datetime.utcnow)
    update_date = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SourceCode(Metadata):
    __tablename__ = 'source_code'
    id = Column(Integer, primary_key=True)
    filename = NonBlankColumn(Text)
    function = BlankColumn(Text)
    module = BlankColumn(Text)

    workspace_id = Column(Integer, ForeignKey('workspace.id'), index=True, nullable=False)
    workspace = relationship('Workspace', backref='source_codes')

    __table_args__ = (
        UniqueConstraint(filename, workspace_id, name='uix_source_code_filename_workspace'),
    )

    @property
    def parent(self):
        return


def set_children_objects(instance, value, parent_field, child_field='id', workspaced=True):
    """
    Override some kind of children of instance. This is useful in one
    to many relationships. It takes care of deleting not used children,
    adding new objects, and keeping the not modified ones the same.
    :param instance: instance of the parent object
    :param value: list of children (values of the child_field)
    :param parent_field: the parent field's relationship to the children name
    :param child_field: the "lookup field" of the children model
    :param workspaced: indicates if the parent model has a workspace
    """
    children_model = getattr(type(instance), parent_field).property.mapper.class_

    value = set(value)
    with db.session.no_autoflush:
        current_value = getattr(instance, parent_field)
        current_value_fields = set(map(operator.attrgetter(child_field), current_value))

        for existing_child in current_value_fields:
            if existing_child not in value:
                removed_instance = next(
                    inst for inst in current_value
                    if getattr(inst, child_field) == existing_child)
                db.session.delete(removed_instance)

        for new_child in value:
            if new_child in current_value_fields:
                continue
            kwargs = {child_field: new_child}
            if workspaced:
                kwargs['workspace'] = instance.workspace
            current_value.append(children_model(**kwargs))


class Hostname(Metadata):
    __tablename__ = 'hostname'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    host_id = Column(Integer, ForeignKey('host.id', ondelete='CASCADE'), index=True, nullable=False)
    host = relationship('Host', backref=backref("hostnames", cascade="all, delete-orphan"))

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('hostnames', cascade="all, delete-orphan", passive_deletes=True),
    )

    __table_args__ = (
        UniqueConstraint(name, host_id, workspace_id, name='uix_hostname_host_workspace'),
    )

    def __str__(self):
        return self.name

    @property
    def parent(self):
        return self.host


class CustomFieldsSchema(db.Model):
    __tablename__ = 'custom_fields_schema'

    id = Column(Integer, primary_key=True)
    field_name = Column(Text, unique=True)
    field_type = Column(Text)
    field_metadata = Column(JSONType, nullable=True)
    field_display_name = Column(Text)
    field_order = Column(Integer)
    table_name = Column(Text)


class VulnerabilityABC(Metadata):
    EASE_OF_RESOLUTIONS = [
        'trivial',
        'simple',
        'moderate',
        'difficult',
        'infeasible'
    ]

    SEVERITY_UNCLASSIFIED = 'unclassified'
    SEVERITY_INFORMATIONAL = 'informational'
    SEVERITY_LOW = 'low'
    SEVERITY_MEDIUM = 'medium'
    SEVERITY_HIGH = 'high'
    SEVERITY_CRITICAL = 'critical'

    SEVERITIES = [
        SEVERITY_UNCLASSIFIED,
        SEVERITY_INFORMATIONAL,
        SEVERITY_LOW,
        SEVERITY_MEDIUM,
        SEVERITY_HIGH,
        SEVERITY_CRITICAL,
    ]

    __abstract__ = True
    id = Column(Integer, primary_key=True)

    data = BlankColumn(Text)
    description = BlankColumn(Text)
    ease_of_resolution = Column(Enum(*EASE_OF_RESOLUTIONS, name='vulnerability_ease_of_resolution'), nullable=True)
    name = NonBlankColumn(Text, nullable=False)
    resolution = BlankColumn(Text)
    severity = Column(Enum(*SEVERITIES, name='vulnerability_severity'), nullable=False, index=True)
    risk = Column(Integer, nullable=True)

    impact_accountability = Column(Boolean, default=False, nullable=False)
    impact_availability = Column(Boolean, default=False, nullable=False)
    impact_confidentiality = Column(Boolean, default=False, nullable=False)
    impact_integrity = Column(Boolean, default=False, nullable=False)

    external_id = BlankColumn(Text)

    custom_fields = Column(JSONType)

    @property
    def parent(self):
        raise NotImplementedError('ABC property called')


class SeveritiesHistogram(db.Model):
    __tablename__ = "severities_histogram"
    __table_args__ = (
        UniqueConstraint('date', 'workspace_id', name='uix_severities_histogram_table_date_workspace_id'),
    )

    SEVERITIES_ALLOWED = [VulnerabilityABC.SEVERITY_MEDIUM,
                          VulnerabilityABC.SEVERITY_HIGH,
                          VulnerabilityABC.SEVERITY_CRITICAL]

    DEFAULT_DAYS_BEFORE = 20

    id = Column(Integer, primary_key=True)
    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('severities_histogram', cascade="all, delete-orphan")
    )
    date = Column(Date, default=date.today, nullable=False)
    medium = Column(Integer, nullable=False)
    high = Column(Integer, nullable=False)
    critical = Column(Integer, nullable=False)
    confirmed = Column(Integer, nullable=False)

    @property
    def parent(self):
        return


class VulnerabilityHitCount(db.Model):
    __tablename__ = "vulnerability_hit_count"

    id = Column(Integer, primary_key=True)
    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('vulnerability_hit_counts', cascade="all, delete-orphan")
    )
    date = Column(Date, nullable=False, default=datetime.utcnow)

    # Low
    low_open_unconfirmed = Column(Integer, nullable=False, default=0)
    low_open_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def low_open_total(self):
        return self.low_open_unconfirmed + self.low_open_confirmed

    low_risk_accepted_unconfirmed = Column(Integer, nullable=False, default=0)
    low_risk_accepted_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def low_risk_accepted_total(self):
        return self.low_risk_accepted_unconfirmed + self.low_risk_accepted_confirmed

    low_re_opened_unconfirmed = Column(Integer, nullable=False, default=0)
    low_re_opened_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def low_re_opened_total(self):
        return self.low_re_opened_unconfirmed + self.low_re_opened_confirmed

    low_closed_unconfirmed = Column(Integer, nullable=False, default=0)
    low_closed_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def low_closed_total(self):
        return self.low_closed_unconfirmed + self.low_closed_confirmed

    @hybrid_property
    def low_total(self):
        return self.low_open_total + self.low_risk_accepted_total + self.low_re_opened_total + self.low_closed_total

    @hybrid_property
    def low_confirmed_total(self):
        return self.low_open_confirmed + self.low_risk_accepted_confirmed + self.low_re_opened_confirmed + \
               self.low_closed_confirmed

    # Medium
    medium_open_unconfirmed = Column(Integer, nullable=False, default=0)
    medium_open_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def medium_open_total(self):
        return self.medium_open_unconfirmed + self.medium_open_confirmed

    medium_risk_accepted_unconfirmed = Column(Integer, nullable=False, default=0)
    medium_risk_accepted_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def medium_risk_accepted_total(self):
        return self.medium_risk_accepted_unconfirmed + self.medium_risk_accepted_confirmed

    medium_re_opened_unconfirmed = Column(Integer, nullable=False, default=0)
    medium_re_opened_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def medium_re_opened_total(self):
        return self.medium_re_opened_unconfirmed + self.medium_re_opened_confirmed

    medium_closed_unconfirmed = Column(Integer, nullable=False, default=0)
    medium_closed_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def medium_closed_total(self):
        return self.medium_closed_unconfirmed + self.medium_closed_confirmed

    @hybrid_property
    def medium_total(self):
        return self.medium_open_total + self.medium_risk_accepted_total + self.medium_re_opened_total + \
               self.medium_closed_total

    @hybrid_property
    def medium_confirmed_total(self):
        return self.medium_open_confirmed + self.medium_risk_accepted_confirmed + self.medium_re_opened_confirmed + \
               self.medium_closed_confirmed

    # High
    high_open_unconfirmed = Column(Integer, nullable=False, default=0)
    high_open_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def high_open_total(self):
        return self.high_open_unconfirmed + self.high_open_confirmed

    high_risk_accepted_unconfirmed = Column(Integer, nullable=False, default=0)
    high_risk_accepted_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def high_risk_accepted_total(self):
        return self.high_risk_accepted_unconfirmed + self.high_risk_accepted_confirmed

    high_re_opened_unconfirmed = Column(Integer, nullable=False, default=0)
    high_re_opened_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def high_re_opened_total(self):
        return self.high_re_opened_unconfirmed + self.high_re_opened_confirmed

    high_closed_unconfirmed = Column(Integer, nullable=False, default=0)
    high_closed_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def high_closed_total(self):
        return self.high_closed_unconfirmed + self.high_closed_confirmed

    @hybrid_property
    def high_total(self):
        return self.high_open_total + self.high_risk_accepted_total + self.high_re_opened_total + self.high_closed_total

    @hybrid_property
    def high_confirmed_total(self):
        return self.high_open_confirmed + self.high_risk_accepted_confirmed + self.high_re_opened_confirmed + \
               self.high_closed_confirmed

    # Critical
    critical_open_unconfirmed = Column(Integer, nullable=False, default=0)
    critical_open_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def critical_open_total(self):
        return self.critical_open_unconfirmed + self.critical_open_confirmed

    critical_risk_accepted_unconfirmed = Column(Integer, nullable=False, default=0)
    critical_risk_accepted_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def critical_risk_accepted_total(self):
        return self.critical_risk_accepted_unconfirmed + self.critical_risk_accepted_confirmed

    critical_re_opened_unconfirmed = Column(Integer, nullable=False, default=0)
    critical_re_opened_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def critical_re_opened_total(self):
        return self.critical_re_opened_unconfirmed + self.critical_re_opened_confirmed

    critical_closed_unconfirmed = Column(Integer, nullable=False, default=0)
    critical_closed_confirmed = Column(Integer, nullable=False, default=0)

    @hybrid_property
    def critical_closed_total(self):
        return self.critical_closed_unconfirmed + self.critical_closed_confirmed

    @hybrid_property
    def critical_total(self):
        return self.critical_open_total + self.critical_risk_accepted_total + self.critical_re_opened_total + \
               self.critical_closed_total

    @hybrid_property
    def critical_confirmed_total(self):
        return self.critical_open_confirmed + self.critical_risk_accepted_confirmed + \
               self.critical_re_opened_confirmed + self.critical_closed_confirmed

    # Specific for open status
    @hybrid_property
    def low_open_total_custom(self):
        return self.low_open_total + self.low_re_opened_total + self.low_risk_accepted_total

    @hybrid_property
    def low_open_confirmed_total_custom(self):
        return self.low_open_confirmed + self.low_re_opened_confirmed + self.low_risk_accepted_confirmed

    @hybrid_property
    def medium_open_total_custom(self):
        return self.medium_open_total + self.medium_re_opened_total + self.medium_risk_accepted_total

    @hybrid_property
    def medium_open_confirmed_total_custom(self):
        return self.medium_open_confirmed + self.medium_re_opened_confirmed + self.medium_risk_accepted_confirmed

    @hybrid_property
    def high_open_total_custom(self):
        return self.high_open_total + self.high_re_opened_total + self.high_risk_accepted_total

    @hybrid_property
    def high_open_confirmed_total_custom(self):
        return self.high_open_confirmed + self.high_re_opened_confirmed + self.high_risk_accepted_confirmed

    @hybrid_property
    def critical_open_total_custom(self):
        return self.critical_open_total + self.critical_re_opened_total + self.critical_risk_accepted_total

    @hybrid_property
    def critical_open_confirmed_total_custom(self):
        return self.critical_open_confirmed + self.critical_re_opened_confirmed + self.critical_risk_accepted_confirmed

    # total counts
    @hybrid_property
    def total(self):
        return self.low_total + self.medium_total + self.high_total + self.critical_total

    @hybrid_property
    def total_confirmed(self):
        return self.low_confirmed_total + self.medium_confirmed_total + self.high_confirmed_total + \
               self.critical_confirmed_total

    @hybrid_property
    def total_open(self):
        return self.low_open_total + self.medium_open_total + self.high_open_total + self.critical_open_total

    @hybrid_property
    def total_closed(self):
        return self.low_closed_total + self.medium_closed_total + self.high_closed_total + self.critical_closed_total

    @hybrid_property
    def total_re_opened(self):
        return self.low_re_opened_total + self.medium_re_opened_total + self.high_re_opened_total + \
               self.critical_re_opened_total

    @hybrid_property
    def total_risk_accepted(self):
        return self.low_risk_accepted_total + self.medium_risk_accepted_total + self.high_risk_accepted_total + \
               self.critical_risk_accepted_total

    @hybrid_property
    def total_open_confirmed(self):
        return self.low_open_confirmed + self.medium_open_confirmed + self.high_open_confirmed + \
               self.critical_open_confirmed

    @hybrid_property
    def total_closed_confirmed(self):
        return self.low_closed_confirmed + self.medium_closed_confirmed + self.high_closed_confirmed + \
               self.critical_closed_confirmed

    @hybrid_property
    def total_re_opened_confirmed(self):
        return self.low_re_opened_confirmed + self.medium_re_opened_confirmed + self.high_re_opened_confirmed + \
               self.critical_re_opened_confirmed

    @hybrid_property
    def total_risk_accepted_confirmed(self):
        return self.low_risk_accepted_confirmed + self.medium_risk_accepted_confirmed + \
               self.high_risk_accepted_confirmed + self.critical_risk_accepted_confirmed

    @hybrid_property
    def total_status(self):
        return self.total_open + self.total_closed + self.total_re_opened + self.total_risk_accepted

    @hybrid_property
    def total_status_confirmed(self):
        return self.total_open_confirmed + self.total_closed_confirmed + self.total_re_opened_confirmed + \
               self.total_risk_accepted_confirmed

    @hybrid_property
    def total_open_confirmed_total_custom(self):
        return self.critical_open_confirmed_total_custom + self.high_open_confirmed_total_custom + \
               self.medium_open_confirmed_total_custom + self.low_open_confirmed_total_custom

    @hybrid_property
    def total_open_total_custom(self):
        return self.critical_open_total_custom + self.high_open_total_custom + self.medium_open_total_custom + \
               self.low_open_total_custom

    @property
    def parent(self):
        return


class CustomAssociationSet(_AssociationSet):
    """
    A custom association set that passes the creator method the both
    the value and the instance of the parent object
    """

    def __init__(self, lazy_collection, creator, value_attr, parent):
        """I have to override this method because the proxy_factory
        class takes different arguments than the hardcoded
        _AssociationSet one.
        In particular, the getter and the setter aren't passed, but
        since I have an instance of the parent (AssociationProxy
        instance) I do the logic here.
        The value_attr argument isn't relevant to this implementation
        """

        if getattr(parent, 'getset_factory', False):
            getter, setter = parent.getset_factory(
                parent.collection_class, parent)
        else:
            getter, setter = parent._default_getset(parent.collection_class)

        super().__init__(lazy_collection, creator, getter, setter, parent)

    def _create(self, value):
        if getattr(self.lazy_collection, 'ref', False):
            # for sqlalchemy previous to 1.3.0b1
            parent_instance = self.lazy_collection.ref()
        else:
            parent_instance = self.lazy_collection.parent
        session = db.session
        conflict_objs = session.new
        try:
            yield self.creator(value, parent_instance)
        except IntegrityError as ex:
            if not is_unique_constraint_violation(ex):
                raise
            # unique constraint failed at database
            # other process/thread won us on the commit
            # we need to fetch already created objs.
            session.rollback()
            for conflict_obj in conflict_objs:
                if not hasattr(conflict_obj, 'name'):
                    # The session can hold elements without a name (although it shouldn't)
                    continue
                if conflict_obj.name == value:
                    continue
                persisted_conflict_obj = session.query(conflict_obj.__class__).filter_by(name=conflict_obj.name).first()
                if persisted_conflict_obj:
                    self.col.add(persisted_conflict_obj)
            yield self.creator(value, parent_instance)

    def add(self, value):
        if value not in self:
            for new_value in self._create(value):
                self.col.add(new_value)


def _build_associationproxy_creator(model_class_name):
    def creator(name, vulnerability):
        """Get or create a reference/policyviolation with the
        corresponding name. This must be workspace aware"""

        # Ugly hack to avoid the fact that Reference is defined after
        # Vulnerability
        model_class = globals()[model_class_name]

        assert (vulnerability.workspace and vulnerability.workspace.id
                is not None), "Unknown workspace id"
        child = model_class.query.filter(
            getattr(model_class, 'workspace') == vulnerability.workspace,
            getattr(model_class, 'name') == name,
        ).first()
        if child is None:
            child = model_class(name, vulnerability.workspace.id)
        return child

    return creator


def _build_associationproxy_creator_non_workspaced(model_class_name, preprocess_value_func: Callable = None):
    def creator(name, vulnerability):
        """Get or create a reference/policyviolation/CVE with the
        corresponding name. This is not workspace aware"""

        # Ugly hack to avoid the fact that Reference is defined after
        # Vulnerability
        model_class = globals()[model_class_name]

        if preprocess_value_func:
            name = preprocess_value_func(name)

        child = model_class.query.filter(
            getattr(model_class, 'name') == name,
        ).first()
        if child is None:
            child = model_class(name)
        return child

    return creator


class VulnerabilityTemplate(VulnerabilityABC):
    __tablename__ = 'vulnerability_template'

    __table_args__ = (
        UniqueConstraint('name', name='uix_vulnerability_template_name'),
    )

    reference_template_instances = relationship(
        "ReferenceTemplate",
        secondary="reference_template_vulnerability_association",
        lazy="joined",
        collection_class=set
    )

    references = association_proxy(
        'reference_template_instances',
        'name',
        proxy_factory=CustomAssociationSet,
        creator=_build_associationproxy_creator_non_workspaced('ReferenceTemplate')
    )

    policy_violation_template_instances = relationship(
        "PolicyViolationTemplate",
        secondary="policy_violation_template_vulnerability_association",
        lazy="joined",
        collection_class=set
    )

    policy_violations = association_proxy(
        'policy_violation_template_instances',
        'name',
        proxy_factory=CustomAssociationSet,
        creator=_build_associationproxy_creator_non_workspaced('PolicyViolationTemplate')
    )
    custom_fields = Column(JSONType)
    shipped = Column(Boolean, nullable=False, default=False)

    # CVSS #

    # CVSS2
    _cvss2_vector_string = Column(Text, nullable=True)

    @hybrid_property
    def cvss2_vector_string(self):
        return self._cvss2_vector_string

    @cvss2_vector_string.setter
    def cvss2_vector_string(self, vector_string):
        self._cvss2_vector_string = vector_string
        if not self._cvss2_vector_string:
            self.init_cvss2_attrs()
            return None
        try:
            cvss2 = cvss.CVSS2(vector_string)
        except Exception as e:
            logger.error(f"Error parsing CVSS2 vector string: {self._cvss2_vector_string}", e)

    def init_cvss2_attrs(self):
        self._cvss2_vector_string = None

    # CVSS3
    _cvss3_vector_string = Column(Text, nullable=True)

    @hybrid_property
    def cvss3_vector_string(self):
        return self._cvss3_vector_string

    @cvss3_vector_string.setter
    def cvss3_vector_string(self, vector_string):
        self._cvss3_vector_string = vector_string
        if not self._cvss3_vector_string:
            self.init_cvss3_attrs()
            return None
        try:
            cvss3 = cvss.CVSS3(vector_string)
        except Exception as e:
            logger.error(f"Error parsing CVSS3 vector string: {self._cvss3_vector_string}", e)

    def init_cvss3_attrs(self):
        self._cvss3_vector_string = None

    # CVSS4
    _cvss4_vector_string = Column(Text, nullable=True)

    @hybrid_property
    def cvss4_vector_string(self):
        return self._cvss4_vector_string

    @cvss4_vector_string.setter
    def cvss4_vector_string(self, vector_string):
        self._cvss4_vector_string = vector_string
        if not self._cvss4_vector_string:
            self.init_cvss4_attrs()
            return None
        try:
            cvss4 = cvss.CVSS4(vector_string)
        except Exception as e:
            logger.error(f"Error parsing CVSS4 vector string: {self._cvss4_vector_string}. Error: {e}")

    def init_cvss4_attrs(self):
        self._cvss4_vector_string = None

    # CVE

    cve = Column(Text, nullable=True, default="")


class CommandObject(db.Model):
    __tablename__ = 'command_object'
    id = Column(Integer, primary_key=True)

    object_id = Column(Integer, nullable=False)
    object_type = Column(Enum(*OBJECT_TYPES, name='object_types'), nullable=False)

    command = relationship('Command', backref='command_objects')
    command_id = Column(Integer, ForeignKey('command.id', ondelete='SET NULL'), index=True)

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('command_objects', cascade="all, delete-orphan")
    )

    create_date = Column(DateTime, default=datetime.utcnow)

    # the following properties are used to know if the command created the specified objects_type
    # remember that this table has a row instances per relationship.
    # this created integer can be used to obtain the total object_type objects created.
    created = _make_command_created_related_object()

    # We are currently using the column property created. However, to avoid losing information
    # we also store a boolean to know if at the moment of created the object related to the
    # Command was created.
    created_persistent = Column(Boolean, nullable=False)

    __table_args__ = (
        Index('ix_command_object_command_id_type', 'command_id', 'object_type'),
        UniqueConstraint('object_id', 'object_type', 'command_id', 'workspace_id',
                         name='uix_command_object_objid_objtype_command_id_ws'),
    )

    @property
    def parent(self):
        return self.command

    @classmethod
    def create(cls, obj, command, add_to_session=True, **kwargs):
        co = cls(obj, workspace=command.workspace, command=command, created_persistent=True, **kwargs)
        if add_to_session:
            db.session.add(co)
        return co

    def __init__(self, object_=None, **kwargs):

        if object_ is not None:
            assert 'object_type' not in kwargs
            assert 'object_id' not in kwargs
            object_type = get_object_type_for(object_)

            # db.session.flush()
            assert object_.id is not None, "object must have an ID. Try flushing the session"
            kwargs['object_id'] = object_.id
            kwargs['object_type'] = object_type
        super().__init__(**kwargs)


def _make_created_objects_sum(object_type_filter):
    where_conditions = [f"command_object.object_type= '{object_type_filter}'",
                        "command_object.command_id = command.id",
                        "command_object.workspace_id = command.workspace_id"]
    return column_property(
        select(func.sum(CommandObject.created)).
        select_from(table('command_object')).
        where(text(' and '.join(where_conditions))).
        scalar_subquery()
    )


def _make_created_objects_sum_joined(object_type_filter, join_filters):
    """
    :param object_type_filter: can be any host, service, vulnerability, credential or any object created from commands.
    :param join_filters: Filter for vulnerability fields.
    :return: column property with sum of created objects.
    """
    where_conditions = [f"command_object.object_type= '{object_type_filter}'",
                        "command_object.command_id = command.id",
                        "vulnerability.id = command_object.object_id ",
                        "command_object.workspace_id = vulnerability.workspace_id"]
    for attr, filter_value in join_filters.items():
        where_conditions.append(f"vulnerability.{attr} = {filter_value}")
    return column_property(
        select(func.sum(CommandObject.created)).
        select_from(table('command_object')).
        select_from(table('vulnerability')).
        where(text(' and '.join(where_conditions))).
        scalar_subquery()
    )


class Command(Metadata):
    IMPORT_SOURCE = [
        'report',
        # all the files the tools export and faraday imports it from the reports directory,
        # gtk manual import or web import.
        'shell',  # command executed on the shell or webshell with hooks connected to faraday.
        'agent',
        'cloud_agent',
        # Not used in this edition - kept for schema/enum parity with black, which creates
        # Command rows with this value to track risk score profile reassignment progress.
        'system',
    ]

    __tablename__ = 'command'
    id = Column(Integer, primary_key=True)
    command = NonBlankColumn(Text)
    tool = NonBlankColumn(Text)
    start_date = Column(DateTime, nullable=False)
    end_date = Column(DateTime, nullable=True)
    ip = BlankColumn(String(250))  # where the command was executed
    hostname = BlankColumn(String(250))  # where the command was executed
    params = BlankColumn(Text)
    user = BlankColumn(String(250))  # os username where the command was executed
    import_source = Column(Enum(*IMPORT_SOURCE, name='import_source_enum'))

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('commands', cascade="all, delete-orphan")
    )
    warnings = Column(String(250), nullable=True)

    sum_created_vulnerabilities = _make_created_objects_sum('vulnerability')
    sum_created_vulnerabilities_web = _make_created_objects_sum_joined('vulnerability',
                                                                       {'type': '\'vulnerability_web\''})
    sum_created_hosts = _make_created_objects_sum('host')
    sum_created_services = _make_created_objects_sum('service')
    sum_created_vulnerability_critical = query_expression(literal(0))
    sum_created_vulnerability_high = query_expression(literal(0))
    sum_created_vulnerability_medium = query_expression(literal(0))
    sum_created_vulnerability_low = query_expression(literal(0))
    sum_created_vulnerability_info = query_expression(literal(0))
    sum_created_vulnerability_unclassified = query_expression(literal(0))

    @classmethod
    def with_severity_counts(cls, query):
        """Augment a Command ORM query with per-severity vulnerability creation counts.

        Uses correlated scalar subqueries so the main query structure (joins, eager
        loads, GROUP BY) is not altered. The attributes default to 0 when this method
        is not called, avoiding overhead on Command queries that don't need counts.
        """
        def _sev_expr(severity):
            where_conditions = [
                "command_object.object_type = 'vulnerability'",
                "command_object.command_id = command.id",
                "vulnerability.id = command_object.object_id",
                "command_object.workspace_id = vulnerability.workspace_id",
                f"vulnerability.severity = '{severity}'",
            ]
            return (
                select(func.sum(CommandObject.created))
                .select_from(table('command_object'))
                .select_from(table('vulnerability'))
                .where(text(' and '.join(where_conditions)))
                .scalar_subquery()
            )

        # populate_existing: SA 2.0 needs this for with_expression to override identity-map instances.
        return query.options(
            with_expression(cls.sum_created_vulnerability_critical, _sev_expr('critical')),
            with_expression(cls.sum_created_vulnerability_high, _sev_expr('high')),
            with_expression(cls.sum_created_vulnerability_medium, _sev_expr('medium')),
            with_expression(cls.sum_created_vulnerability_low, _sev_expr('low')),
            with_expression(cls.sum_created_vulnerability_info, _sev_expr('informational')),
            with_expression(cls.sum_created_vulnerability_unclassified, _sev_expr('unclassified')),
        ).execution_options(populate_existing=True)

    agent_execution = relationship(
        'AgentExecution',
        uselist=False,
        back_populates="command"
    )

    tasks = Column(JSONType, nullable=True, default=[])

    # Per-batch import counters, appended atomically by each Celery batch and
    # collapsed into totals by finalize_report. See utils/bulk_create.sum_import_stats.
    import_stats = Column(JSONType, nullable=True)

    @property
    def parent(self):
        return


class Host(Metadata):
    __tablename__ = 'host'
    id = Column(Integer, primary_key=True)
    ip = NonBlankColumn(Text)  # IP v4 or v6
    description = BlankColumn(Text)
    os = BlankColumn(Text)

    owned = Column(Boolean, nullable=False, default=False)

    default_gateway_ip = BlankColumn(Text)
    default_gateway_mac = BlankColumn(Text)

    mac = BlankColumn(Text)
    net_segment = BlankColumn(Text)

    commands = relationship(
        'Command',
        secondary='command_object',
        primaryjoin='and_(Host.id == CommandObject.object_id, CommandObject.object_type == "host")',
        collection_class=set,
        passive_deletes=True
    )

    services = relationship(
        'Service',
        order_by='Service.protocol,Service.port',
        cascade="all, delete-orphan"
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref("hosts", cascade="all, delete-orphan", passive_deletes=True)
    )

    open_service_count = _make_generic_count_property('host', 'service', where=text("service.status = 'open'"))
    total_service_count = _make_generic_count_property('host', 'service')

    vulnerability_count = column_property(
        (
            select(func.count(text('vulnerability.id')))
            .select_from(text('vulnerability'))
            .where(text('vulnerability.host_id = host.id'))
            .scalar_subquery()
        ) + (
            select(func.count(text('vulnerability.id')))
            .select_from(text('vulnerability, service'))
            .where(text('vulnerability.service_id = service.id and service.host_id = host.id'))
            .scalar_subquery()
        ),
        deferred=True,
    )

    creator_command_id = column_property(
        select(CommandObject.command_id)
        .where(CommandObject.object_type == 'host')
        .where(text('command_object.object_id = host.id'))
        .where(CommandObject.workspace_id == workspace_id)
        .order_by(asc(CommandObject.create_date))
        .limit(1)
        .scalar_subquery(),
        deferred=True,
    )

    creator_command_tool = column_property(
        select(Command.tool)
        .select_from(join(Command, CommandObject, Command.id == CommandObject.command_id))
        .where(CommandObject.object_type == 'host')
        .where(text('command_object.object_id = host.id'))
        .where(CommandObject.workspace_id == workspace_id)
        .order_by(asc(CommandObject.create_date))
        .limit(1)
        .scalar_subquery(),
        deferred=True,
    )

    creator_command_params = column_property(
        select(Command.params)
        .select_from(join(Command, CommandObject, Command.id == CommandObject.command_id))
        .where(CommandObject.object_type == 'host')
        .where(text('command_object.object_id = host.id'))
        .where(CommandObject.workspace_id == workspace_id)
        .order_by(asc(CommandObject.create_date))
        .limit(1)
        .scalar_subquery(),
        deferred=True,
    )

    __table_args__ = (
        UniqueConstraint(ip, workspace_id, name='uix_host_ip_workspace'),
    )

    vulnerability_critical_generic_count = Column(Integer, server_default=text("0"))
    vulnerability_high_generic_count = Column(Integer, server_default=text("0"))
    vulnerability_medium_generic_count = Column(Integer, server_default=text("0"))
    vulnerability_low_generic_count = Column(Integer, server_default=text("0"))
    vulnerability_info_generic_count = Column(Integer, server_default=text("0"))
    vulnerability_unclassified_generic_count = Column(Integer, server_default=text("0"))

    importance = Column(Integer, default=0)

    risk = Column(Integer, default=0)

    @classmethod
    def query_with_count(cls, host_ids, workspace):
        query = cls.query.join(Workspace).filter(Workspace.id == workspace.id)
        if host_ids:
            query = query.filter(cls.id.in_(host_ids))
        return query.options(
            undefer(cls.open_service_count),
            joinedload(cls.hostnames),
            joinedload(cls.services),
            joinedload(cls.update_user),
            joinedload(getattr(cls, 'creator')).load_only(User.username),
        ).limit(None).offset(0)

    @property
    def parent(self):
        return

    def set_hostnames(self, new_hostnames):
        """Override the host's hostnames. Take care of deleting old not
        used hostnames and to leave the sames the ones that weren't
        modified

        This function was thought to update existing objects, it shouldn't
        be used when creating!
        """
        return set_children_objects(self, new_hostnames,
                                    parent_field='hostnames',
                                    child_field='name')


cve_vulnerability_association = db.Table(
    'cve_association',
    Column('vulnerability_id', Integer,
           db.ForeignKey('vulnerability.id', ondelete='CASCADE'), nullable=False),
    Column('cve_id', Integer, db.ForeignKey('cve.id'), nullable=False),
    Index('ix_cve_association_vulnerability_id', 'vulnerability_id'),
)


class CVE(db.Model):
    __tablename__ = 'cve'

    CVE_PATTERN = r'CVE-\d{4}-\d{4,7}'

    id = Column(Integer, primary_key=True)
    name = Column(String(24), unique=True)
    year = Column(Integer, nullable=True)
    identifier = Column(Integer, nullable=True)

    # TODO: add customer inserted flag
    # Other fields TBD

    vulnerabilities = relationship("VulnerabilityGeneric", secondary=cve_vulnerability_association)

    def __str__(self):
        return f'{self.id}'

    def __init__(self, name=None, **kwargs):
        logger.debug(f'cve found {name}')
        try:
            name = name.upper()
            _, year, identifier = name.split("-")
            super().__init__(name=name, year=year, identifier=identifier, **kwargs)
        except ValueError as e:
            logger.error("Invalid cve format. Should be CVE-YEAR-ID.")
            raise ValueError("Invalid cve format. Should be CVE-YEAR-NUMBERID.") from e


class Service(Metadata):
    STATUSES = [
        'open',
        'closed',
        'filtered'
    ]
    __tablename__ = 'service'
    id = Column(Integer, primary_key=True)
    name = BlankColumn(Text)
    description = BlankColumn(Text)
    port = Column(Integer, nullable=False)
    owned = Column(Boolean, nullable=False, default=False)

    protocol = NonBlankColumn(Text)
    status = Column(Enum(*STATUSES, name='service_statuses'), nullable=False)
    version = BlankColumn(Text)

    banner = BlankColumn(Text)

    host_id = Column(Integer, ForeignKey('host.id', ondelete='CASCADE'), index=True, nullable=False)

    commands = relationship(
        'Command',
        secondary='command_object',
        primaryjoin='and_(Service.id == CommandObject.object_id, CommandObject.object_type == "service")',
        collection_class=set,
        passive_deletes=True
    )

    host = relationship(
        'Host',
        foreign_keys=[host_id],
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('services', cascade="all, delete-orphan", passive_deletes=True),
    )

    vulnerability_count = _make_generic_count_property('service',
                                                       'vulnerability')

    creator_command_id = column_property(
        select(CommandObject.command_id)
        .where(CommandObject.object_type == 'service')
        .where(text('command_object.object_id = service.id'))
        .where(CommandObject.workspace_id == workspace_id)
        .order_by(asc(CommandObject.create_date))
        .limit(1)
        .scalar_subquery(),
        deferred=True,
    )

    __table_args__ = (
        UniqueConstraint(port, protocol, host_id, workspace_id, name='uix_service_port_protocol_host_workspace'),
    )

    @property
    def parent(self):
        return self.host

    @property
    def summary(self):
        if self.version and self.version.lower() != "unknown":
            version = " (" + self.version + ")"
        else:
            version = ""
        return f"({self.port}/{self.protocol}) {self.name}{version or ''}"


cwe_vulnerability_association = Table(
    'cwe_vulnerability_association',
    db.Model.metadata,
    Column('cwe_id', Integer, ForeignKey('cwe.id', ondelete='CASCADE')),
    Column('vulnerability_id', Integer, ForeignKey('vulnerability.id', ondelete='CASCADE')),
    Index('ix_cwe_vulnerability_association_vulnerability_id', 'vulnerability_id'),
)

owasp_vulnerability_association = Table(
    'owasp_vulnerability_association',
    db.Model.metadata,
    Column('owasp_id', Integer, ForeignKey('owasp.id', ondelete='CASCADE')),
    Column('vulnerability_id', Integer, ForeignKey('vulnerability.id', ondelete='CASCADE')),
    Index('ix_owasp_vulnerability_association_vulnerability_id', 'vulnerability_id'),
)

association_table_vulnerabilities_credentials = Table(
    'association_table_vulnerabilities_credentials',
    db.Model.metadata,
    Column('vulnerability_id', Integer, ForeignKey('vulnerability.id', ondelete='CASCADE')),
    Column('credential_id', Integer, ForeignKey('credential.id', ondelete='CASCADE')),
    UniqueConstraint('vulnerability_id', 'credential_id', name='uix_vuln_cred_pair'),
    Index('ix_association_vuln_creds_vuln_id', 'vulnerability_id'),
    Index('ix_association_vuln_creds_cred_id', 'credential_id')
)


class VulnerabilityGroup(db.Model):
    __tablename__ = 'vulnerability_group'
    id = Column(Integer, primary_key=True)
    title = NonBlankColumn(Text)
    is_automatic = Column(Boolean, nullable=True)
    count = Column(Integer, nullable=False, default=0)
    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship('Workspace', backref=backref('vulnerability_groups', passive_deletes=True))

    @property
    def parent(self):
        return


class VulnerabilityGeneric(VulnerabilityABC):
    STATUS_OPEN = 'open'
    STATUS_RE_OPENED = 're-opened'
    STATUS_CLOSED = 'closed'
    STATUS_RISK_ACCEPTED = 'risk-accepted'

    STATUSES = [
        STATUS_OPEN,
        STATUS_CLOSED,
        STATUS_RE_OPENED,
        STATUS_RISK_ACCEPTED
    ]
    VULN_TYPES = [
        'vulnerability',
        'vulnerability_web',
        'vulnerability_code'
    ]

    __tablename__ = 'vulnerability'
    __table_args__ = (
        Index('ix_vulnerability_workspace_id_risk', 'workspace_id'),
    )

    id = Column(Integer, primary_key=True)
    _tmp_id = Column(Integer)
    confirmed = Column(Boolean, nullable=False, default=False)
    # Triage state. `triaged` is derived by faraday.server.utils.triage, never set directly.
    false_positive = Column(Boolean, nullable=False, default=False, server_default=text('false'))
    triaged = Column(Boolean, nullable=False, default=False, server_default=text('false'))
    triaged_at = Column(DateTime, nullable=True)
    triaged_by_id = Column(Integer, ForeignKey('faraday_user.id', ondelete="SET NULL"), nullable=True)
    triaged_by = relationship('User', foreign_keys=[triaged_by_id])
    status = Column(Enum(*STATUSES, name='vulnerability_statuses'), nullable=False, default="open")
    type = Column(Enum(*VULN_TYPES, name='vulnerability_types'), nullable=False)
    issuetracker = BlankColumn(Text)
    association_date = Column(DateTime, nullable=True)
    disassociated_manually = Column(Boolean, nullable=False, default=False)
    tool = BlankColumn(Text, nullable=False)
    method = BlankColumn(Text)
    parameters = BlankColumn(Text)
    parameter_name = BlankColumn(Text)
    path = BlankColumn(Text)
    query_string = BlankColumn(Text)
    request = BlankColumn(Text)
    response = BlankColumn(Text)
    website = BlankColumn(Text)
    status_code = Column(Integer, nullable=True)
    epss = Column(Float, nullable=True)  # Exploit Prediction Scoring System (EPSS)
    is_main = Column(Boolean, nullable=True, default=None)
    vulnerability_duplicate_id = Column(Integer, nullable=True)
    group_id = Column(
        Integer,
        ForeignKey('vulnerability_group.id', ondelete='SET NULL'),
        index=True,
        nullable=True,
        default=None,
    )

    @hybrid_property
    def group_count(self):
        if not self.is_main or self.group_id is None:
            return None
        if self.group:
            return self.group.count
        return None

    @group_count.expression
    def group_count(cls):
        inner = (
            select(func.count(text('v.id')))
            .select_from(text('vulnerability as v'))
            .where(text('v.group_id = vulnerability.group_id'))
            .where(cls.group_id.isnot(None))
            .scalar_subquery()
        )
        return case(
            (cls.is_main.is_(True), inner),
            else_=None
        )

    group = relationship("VulnerabilityGroup", backref=backref('vulnerabilities', passive_deletes=True))
    vulnerability_template_id = Column(
        Integer,
        ForeignKey('vulnerability_template.id', ondelete='SET NULL'),
        index=True,
        nullable=True,
    )

    vulnerability_template = relationship('VulnerabilityTemplate',
                                          backref=backref('duplicate_vulnerabilities', passive_deletes='all'))

    status_history = relationship(
        'VulnerabilityStatusHistory',
        backref='vulnerability',
        cascade="all, delete-orphan",
        foreign_keys="VulnerabilityStatusHistory.vulnerability_id",
        primaryjoin="VulnerabilityGeneric.id == VulnerabilityStatusHistory.vulnerability_id",
        order_by="desc(VulnerabilityStatusHistory.change_date)"
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        backref=backref('vulnerabilities', cascade="all, delete-orphan", passive_deletes=True)
    )

    cve_instances = relationship("CVE",
                                 secondary=cve_vulnerability_association,
                                 collection_class=set)

    cve = association_proxy('cve_instances',
                            'name',
                            proxy_factory=CustomAssociationSet,
                            creator=_build_associationproxy_creator_non_workspaced('CVE', lambda c: c.upper()))

    refs = relationship(
        'VulnerabilityReference',
        cascade="all, delete-orphan",
        backref=backref("vulnerabilities")
    )

    commands = relationship(
        'Command',
        secondary='command_object',
        primaryjoin='and_(VulnerabilityGeneric.id == CommandObject.object_id, CommandObject.object_type == "vulnerability")',
        collection_class=set,
        passive_deletes=True,
    )

    credentials = relationship("Credential",
                               secondary='association_table_vulnerabilities_credentials',
                               back_populates='vulnerabilities')

    _cvss2_vector_string = Column(Text, nullable=True)
    cvss2_base_score = Column(Float)
    cvss2_exploitability_score = Column(Float)
    cvss2_impact_score = Column(Float)
    cvss2_base_severity = Column(Text, nullable=True)
    cvss2_temporal_score = Column(Float)
    cvss2_temporal_severity = Column(Text, nullable=True)
    cvss2_environmental_score = Column(Float)
    cvss2_environmental_severity = Column(Text, nullable=True)
    cvss2_access_vector = Column(Text, nullable=True)
    cvss2_access_complexity = Column(Text, nullable=True)
    cvss2_authentication = Column(Text, nullable=True)
    cvss2_confidentiality_impact = Column(Text, nullable=True)
    cvss2_integrity_impact = Column(Text, nullable=True)
    cvss2_availability_impact = Column(Text, nullable=True)
    cvss2_exploitability = Column(Text, nullable=True)
    cvss2_remediation_level = Column(Text, nullable=True)
    cvss2_report_confidence = Column(Text, nullable=True)
    cvss2_collateral_damage_potential = Column(Text, nullable=True)
    cvss2_target_distribution = Column(Text, nullable=True)
    cvss2_confidentiality_requirement = Column(Text, nullable=True)
    cvss2_integrity_requirement = Column(Text, nullable=True)
    cvss2_availability_requirement = Column(Text, nullable=True)

    owasp = relationship('OWASP', secondary=owasp_vulnerability_association)

    last_detected = Column(DateTime, nullable=True)

    @hybrid_property
    def cvss2_vector_string(self):
        return self._cvss2_vector_string

    @cvss2_vector_string.setter
    def cvss2_vector_string(self, vector_string):
        self._cvss2_vector_string = vector_string
        self.set_cvss2_attrs()

    def init_cvss2_attrs(self):
        self._cvss2_vector_string = None
        self.cvss2_base_score = None
        self.cvss2_base_severity = None
        self.cvss2_temporal_score = None
        self.cvss2_temporal_severity = None
        self.cvss2_environmental_score = None
        self.cvss2_environmental_severity = None
        self.cvss2_access_vector = None
        self.cvss2_access_complexity = None
        self.cvss2_authentication = None
        self.cvss2_confidentiality_impact = None
        self.cvss2_integrity_impact = None
        self.cvss2_availability_impact = None
        self.cvss2_exploitability = None
        self.cvss2_remediation_level = None
        self.cvss2_report_confidence = None
        self.cvss2_collateral_damage_potential = None
        self.cvss2_target_distribution = None
        self.cvss2_confidentiality_requirement = None
        self.cvss2_integrity_requirement = None
        self.cvss2_availability_requirement = None
        self.cvss2_exploitability_score = None
        self.cvss2_impact_score = None

    def set_cvss2_attrs(self):
        """
        Parse cvss2 and assign attributes
        """
        if not self.cvss2_vector_string:
            self.init_cvss2_attrs()
            return None
        try:
            cvss_instance = cvss.CVSS2(self.cvss2_vector_string)
            self.cvss2_base_score = get_base_score(cvss_instance)
            self.cvss2_base_severity = get_severity(cvss_instance, 'B')
            self.cvss2_temporal_score = get_temporal_score(cvss_instance)
            self.cvss2_temporal_severity = get_severity(cvss_instance, 'T')
            self.cvss2_environmental_score = get_environmental_score(cvss_instance)
            self.cvss2_environmental_severity = get_severity(cvss_instance, 'E')
            self.cvss2_access_vector = get_propper_value(cvss_instance, 'AV')
            self.cvss2_access_complexity = get_propper_value(cvss_instance, 'AC')
            self.cvss2_authentication = get_propper_value(cvss_instance, 'Au')
            self.cvss2_confidentiality_impact = get_propper_value(cvss_instance, 'C')
            self.cvss2_integrity_impact = get_propper_value(cvss_instance, 'I')
            self.cvss2_availability_impact = get_propper_value(cvss_instance, 'A')
            self.cvss2_exploitability = get_propper_value(cvss_instance, 'E')
            self.cvss2_remediation_level = get_propper_value(cvss_instance, 'RL')
            self.cvss2_report_confidence = get_propper_value(cvss_instance, 'RC')
            self.cvss2_collateral_damage_potential = get_propper_value(cvss_instance, 'CDP')
            self.cvss2_target_distribution = get_propper_value(cvss_instance, 'TD')
            self.cvss2_confidentiality_requirement = get_propper_value(cvss_instance, 'CR')
            self.cvss2_integrity_requirement = get_propper_value(cvss_instance, 'IR')
            self.cvss2_availability_requirement = get_propper_value(cvss_instance, 'AR')
            self.cvss2_exploitability_score = get_exploitability_score(cvss_instance)
            self.cvss2_impact_score = get_impact_score(cvss_instance)
        except Exception as e:
            logger.error("Could not parse cvss %s. %s", self.cvss2_vector_string, e)

    _cvss3_vector_string = Column(Text, nullable=True)
    cvss3_base_score = Column(Float)
    cvss3_exploitability_score = Column(Float)
    cvss3_impact_score = Column(Float)
    cvss3_base_severity = Column(Text, nullable=True)
    cvss3_temporal_score = Column(Float)
    cvss3_temporal_severity = Column(Text, nullable=True)
    cvss3_environmental_score = Column(Float)
    cvss3_environmental_severity = Column(Text, nullable=True)
    cvss3_attack_vector = Column(Text, nullable=True)
    cvss3_attack_complexity = Column(Text, nullable=True)
    cvss3_privileges_required = Column(Text, nullable=True)
    cvss3_user_interaction = Column(Text, nullable=True)
    cvss3_confidentiality_impact = Column(Text, nullable=True)
    cvss3_integrity_impact = Column(Text, nullable=True)
    cvss3_availability_impact = Column(Text, nullable=True)
    cvss3_exploit_code_maturity = Column(Text, nullable=True)
    cvss3_remediation_level = Column(Text, nullable=True)
    cvss3_report_confidence = Column(Text, nullable=True)
    cvss3_confidentiality_requirement = Column(Text, nullable=True)
    cvss3_integrity_requirement = Column(Text, nullable=True)
    cvss3_availability_requirement = Column(Text, nullable=True)
    cvss3_modified_attack_vector = Column(Text, nullable=True)
    cvss3_modified_attack_complexity = Column(Text, nullable=True)
    cvss3_modified_privileges_required = Column(Text, nullable=True)
    cvss3_modified_user_interaction = Column(Text, nullable=True)
    cvss3_modified_scope = Column(Text, nullable=True)
    cvss3_modified_confidentiality_impact = Column(Text, nullable=True)
    cvss3_modified_integrity_impact = Column(Text, nullable=True)
    cvss3_modified_availability_impact = Column(Text, nullable=True)
    cvss3_scope = Column(Text, nullable=True)

    @hybrid_property
    def cvss3_vector_string(self):
        return self._cvss3_vector_string

    @cvss3_vector_string.setter
    def cvss3_vector_string(self, vector_string):
        self._cvss3_vector_string = vector_string
        self.set_cvss3_attrs()

    def init_cvss3_attrs(self):
        self._cvss3_vector_string = None
        self.cvss3_base_score = None
        self.cvss3_base_severity = None
        self.cvss3_temporal_score = None
        self.cvss3_temporal_severity = None
        self.cvss3_environmental_score = None
        self.cvss3_environmental_severity = None
        self.cvss3_attack_vector = None
        self.cvss3_attack_complexity = None
        self.cvss3_privileges_required = None
        self.cvss3_user_interaction = None
        self.cvss3_scope = None
        self.cvss3_confidentiality_impact = None
        self.cvss3_integrity_impact = None
        self.cvss3_availability_impact = None
        self.cvss3_exploit_code_maturity = None
        self.cvss3_remediation_level = None
        self.cvss3_report_confidence = None
        self.cvss3_confidentiality_requirement = None
        self.cvss3_integrity_requirement = None
        self.cvss3_availability_requirement = None
        self.cvss3_modified_attack_vector = None
        self.cvss3_modified_attack_complexity = None
        self.cvss3_modified_privileges_required = None
        self.cvss3_modified_user_interaction = None
        self.cvss3_modified_scope = None
        self.cvss3_modified_confidentiality_impact = None
        self.cvss3_modified_integrity_impact = None
        self.cvss3_modified_availability_impact = None
        self.cvss3_exploitability_score = None
        self.cvss3_impact_score = None

    def set_cvss3_attrs(self):
        """
        Parse cvss2 and assign attributes
        """
        if not self.cvss3_vector_string:
            self.init_cvss3_attrs()
            return None

        try:
            cvss_instance = cvss.CVSS3(self.cvss3_vector_string)
            self.cvss3_base_score = get_base_score(cvss_instance)
            self.cvss3_base_severity = get_severity(cvss_instance, 'B')
            self.cvss3_temporal_score = get_temporal_score(cvss_instance)
            self.cvss3_temporal_severity = get_severity(cvss_instance, 'T')
            self.cvss3_environmental_score = get_environmental_score(cvss_instance)
            self.cvss3_environmental_severity = get_severity(cvss_instance, 'E')
            self.cvss3_attack_vector = get_propper_value(cvss_instance, 'AV')
            self.cvss3_attack_complexity = get_propper_value(cvss_instance, 'AC')
            self.cvss3_privileges_required = get_propper_value(cvss_instance, 'PR')
            self.cvss3_user_interaction = get_propper_value(cvss_instance, 'UI')
            self.cvss3_scope = get_propper_value(cvss_instance, 'S')
            self.cvss3_confidentiality_impact = get_propper_value(cvss_instance, 'C')
            self.cvss3_integrity_impact = get_propper_value(cvss_instance, 'I')
            self.cvss3_availability_impact = get_propper_value(cvss_instance, 'A')
            self.cvss3_exploit_code_maturity = get_propper_value(cvss_instance, 'E')
            self.cvss3_remediation_level = get_propper_value(cvss_instance, 'RL')
            self.cvss3_report_confidence = get_propper_value(cvss_instance, 'RC')
            self.cvss3_confidentiality_requirement = get_propper_value(cvss_instance, 'CR')
            self.cvss3_integrity_requirement = get_propper_value(cvss_instance, 'IR')
            self.cvss3_availability_requirement = get_propper_value(cvss_instance, 'AR')
            self.cvss3_modified_attack_vector = get_propper_value(cvss_instance, 'MAV')
            self.cvss3_modified_attack_complexity = get_propper_value(cvss_instance, 'MAC')
            self.cvss3_modified_privileges_required = get_propper_value(cvss_instance, 'MPR')
            self.cvss3_modified_user_interaction = get_propper_value(cvss_instance, 'MUI')
            self.cvss3_modified_scope = get_propper_value(cvss_instance, 'MS')
            self.cvss3_modified_confidentiality_impact = get_propper_value(cvss_instance, 'MC')
            self.cvss3_modified_integrity_impact = get_propper_value(cvss_instance, 'MI')
            self.cvss3_modified_availability_impact = get_propper_value(cvss_instance, 'MA')
            self.cvss3_exploitability_score = get_exploitability_score(cvss_instance)
            self.cvss3_impact_score = get_impact_score(cvss_instance)
        except Exception as e:
            logger.error("Could not parse cvss %s. %s", self.cvss3_vector_string, e)

    _cvss4_vector_string = Column(Text, nullable=True)
    cvss4_base_score = Column(Float)
    cvss4_base_severity = Column(Text, nullable=True)
    cvss4_attack_vector = Column(Text, nullable=True)
    cvss4_attack_complexity = Column(Text, nullable=True)
    cvss4_attack_requirements = Column(Text, nullable=True)
    cvss4_privileges_required = Column(Text, nullable=True)
    cvss4_user_interaction = Column(Text, nullable=True)
    cvss4_vulnerable_system_confidentiality_impact = Column(Text, nullable=True)
    cvss4_subsequent_system_confidentiality_impact = Column(Text, nullable=True)
    cvss4_vulnerable_system_integrity_impact = Column(Text, nullable=True)
    cvss4_subsequent_system_integrity_impact = Column(Text, nullable=True)
    cvss4_vulnerable_system_availability_impact = Column(Text, nullable=True)
    cvss4_subsequent_system_availability_impact = Column(Text, nullable=True)
    cvss4_safety = Column(Text, nullable=True)
    cvss4_automatable = Column(Text, nullable=True)
    cvss4_recovery = Column(Text, nullable=True)
    cvss4_value_density = Column(Text, nullable=True)
    cvss4_vulnerability_response_effort = Column(Text, nullable=True)
    cvss4_provider_urgency = Column(Text, nullable=True)
    cvss4_modified_attack_vector = Column(Text, nullable=True)
    cvss4_modified_attack_complexity = Column(Text, nullable=True)
    cvss4_modified_attack_requirements = Column(Text, nullable=True)
    cvss4_modified_privileges_required = Column(Text, nullable=True)
    cvss4_modified_user_interaction = Column(Text, nullable=True)
    cvss4_modified_vulnerable_system_confidentiality_impact = Column(Text, nullable=True)
    cvss4_modified_subsequent_system_confidentiality_impact = Column(Text, nullable=True)
    cvss4_modified_vulnerable_system_integrity_impact = Column(Text, nullable=True)
    cvss4_modified_subsequent_system_integrity_impact = Column(Text, nullable=True)
    cvss4_modified_vulnerable_system_availability_impact = Column(Text, nullable=True)
    cvss4_modified_subsequent_system_availability_impact = Column(Text, nullable=True)
    cvss4_confidentiality_requirement = Column(Text, nullable=True)
    cvss4_integrity_requirement = Column(Text, nullable=True)
    cvss4_availability_requirement = Column(Text, nullable=True)
    cvss4_exploit_maturity = Column(Text, nullable=True)

    @hybrid_property
    def cvss4_vector_string(self):
        return self._cvss4_vector_string

    @cvss4_vector_string.setter
    def cvss4_vector_string(self, vector_string):
        self._cvss4_vector_string = vector_string
        self.set_cvss4_attrs()

    def init_cvss4_attrs(self):
        self._cvss4_vector_string = None
        self.cvss4_base_score = None
        self.cvss4_base_severity = None
        self.cvss4_attack_vector = None
        self.cvss4_attack_complexity = None
        self.cvss4_attack_requirements = None
        self.cvss4_privileges_required = None
        self.cvss4_user_interaction = None
        self.cvss4_vulnerable_system_confidentiality_impact = None
        self.cvss4_subsequent_system_confidentiality_impact = None
        self.cvss4_vulnerable_system_integrity_impact = None
        self.cvss4_subsequent_system_integrity_impact = None
        self.cvss4_vulnerable_system_availability_impact = None
        self.cvss4_subsequent_system_availability_impact = None
        self.cvss4_safety = None
        self.cvss4_automatable = None
        self.cvss4_recovery = None
        self.cvss4_value_density = None
        self.cvss4_vulnerability_response_effort = None
        self.cvss4_provider_urgency = None
        self.cvss4_modified_attack_vector = None
        self.cvss4_modified_attack_complexity = None
        self.cvss4_modified_attack_requirements = None
        self.cvss4_modified_privileges_required = None
        self.cvss4_modified_user_interaction = None
        self.cvss4_modified_vulnerable_system_confidentiality_impact = None
        self.cvss4_modified_subsequent_system_confidentiality_impact = None
        self.cvss4_modified_vulnerable_system_integrity_impact = None
        self.cvss4_modified_subsequent_system_integrity_impact = None
        self.cvss4_modified_vulnerable_system_availability_impact = None
        self.cvss4_modified_subsequent_system_availability_impact = None
        self.cvss4_confidentiality_requirement = None
        self.cvss4_integrity_requirement = None
        self.cvss4_availability_requirement = None
        self.cvss4_exploit_maturity = None

    def set_cvss4_attrs(self):
        """
        Parse cvss2 and assign attributes
        """
        if not self.cvss4_vector_string:
            self.init_cvss4_attrs()
            return None

        try:
            cvss_instance = cvss.CVSS4(self.cvss4_vector_string)
            self.cvss4_base_score = get_base_score(cvss_instance)
            self.cvss4_base_severity = get_severity(cvss_instance, 'B')
            self.cvss4_attack_vector = get_propper_value(cvss_instance, 'AV')
            self.cvss4_attack_complexity = get_propper_value(cvss_instance, 'AC')
            self.cvss4_attack_requirements = get_propper_value(cvss_instance, 'AT')
            self.cvss4_privileges_required = get_propper_value(cvss_instance, 'PR')
            self.cvss4_user_interaction = get_propper_value(cvss_instance, 'UI')
            self.cvss4_vulnerable_system_confidentiality_impact = get_propper_value(cvss_instance, 'VC')
            self.cvss4_subsequent_system_confidentiality_impact = get_propper_value(cvss_instance, 'SC')
            self.cvss4_vulnerable_system_integrity_impact = get_propper_value(cvss_instance, 'VI')
            self.cvss4_subsequent_system_integrity_impact = get_propper_value(cvss_instance, 'SI')
            self.cvss4_vulnerable_system_availability_impact = get_propper_value(cvss_instance, 'VA')
            self.cvss4_subsequent_system_availability_impact = get_propper_value(cvss_instance, 'SA')
            self.cvss4_safety = get_propper_value(cvss_instance, 'S')
            self.cvss4_automatable = get_propper_value(cvss_instance, 'AU')
            self.cvss4_recovery = get_propper_value(cvss_instance, 'R')
            self.cvss4_value_density = get_propper_value(cvss_instance, 'V')
            self.cvss4_vulnerability_response_effort = get_propper_value(cvss_instance, 'RE')
            self.cvss4_provider_urgency = get_propper_value(cvss_instance, 'U')
            self.cvss4_modified_attack_vector = get_propper_value(cvss_instance, 'MAV')
            self.cvss4_modified_attack_complexity = get_propper_value(cvss_instance, 'MAC')
            self.cvss4_modified_attack_requirements = get_propper_value(cvss_instance, 'MAT')
            self.cvss4_modified_privileges_required = get_propper_value(cvss_instance, 'MPR')
            self.cvss4_modified_user_interaction = get_propper_value(cvss_instance, 'MUI')
            self.cvss4_modified_vulnerable_system_confidentiality_impact = get_propper_value(cvss_instance, 'MVC')
            self.cvss4_modified_subsequent_system_confidentiality_impact = get_propper_value(cvss_instance, 'MSC')
            self.cvss4_modified_vulnerable_system_integrity_impact = get_propper_value(cvss_instance, 'MVI')
            self.cvss4_modified_subsequent_system_integrity_impact = get_propper_value(cvss_instance, 'MSI')
            self.cvss4_modified_vulnerable_system_availability_impact = get_propper_value(cvss_instance, 'MVA')
            self.cvss4_modified_subsequent_system_availability_impact = get_propper_value(cvss_instance, 'MSA')
            self.cvss4_confidentiality_requirement = get_propper_value(cvss_instance, 'CR')
            self.cvss4_integrity_requirement = get_propper_value(cvss_instance, 'IR')
            self.cvss4_availability_requirement = get_propper_value(cvss_instance, 'AR')
            self.cvss4_exploit_maturity = get_propper_value(cvss_instance, 'E')
        except Exception as e:
            logger.error("Could not parse cvss %s. %s", self.cvss4_vector_string, e)

    cwe = relationship('CWE', secondary=cwe_vulnerability_association)

    reference_instances = relationship(
        "Reference",
        secondary="reference_vulnerability_association",
        collection_class=set
    )

    references = association_proxy(
        'reference_instances', 'name',
        proxy_factory=CustomAssociationSet,
        creator=_build_associationproxy_creator('Reference'))

    policy_violation_instances = relationship(
        "PolicyViolation",
        secondary="policy_violation_vulnerability_association",
        collection_class=set
    )

    policy_violations = association_proxy(
        'policy_violation_instances', 'name',
        proxy_factory=CustomAssociationSet,
        creator=_build_associationproxy_creator('PolicyViolation'))

    evidence = relationship(
        "File",
        primaryjoin="and_(File.object_id==VulnerabilityGeneric.id, File.object_type=='vulnerability')",
        foreign_keys="File.object_id",
        cascade="all, delete-orphan"
    )

    tags = relationship(
        "Tag",
        secondary="tag_object",
        primaryjoin="and_(TagObject.object_id==VulnerabilityGeneric.id, TagObject.object_type=='vulnerability')",
        collection_class=set,
    )

    host_id = Column(Integer, ForeignKey(Host.id, ondelete='CASCADE'), index=True)
    host = relationship(
        'Host',
        backref=backref("vulnerabilities", cascade="all, delete-orphan"),
        foreign_keys=[host_id],
    )

    @declared_attr
    def service_id(self):
        return Column(Integer, db.ForeignKey('service.id', ondelete='CASCADE'), index=True)

    __mapper_args__ = {
        'polymorphic_on': type
    }

    @property
    def attachments(self):
        return db.session.query(File).filter_by(
            object_id=self.id,
            object_type='vulnerability'
        )

    @hybrid_property
    def target(self):
        return self.target_host_ip

    @property
    def has_duplicate(self):
        return self.vulnerability_duplicate_id is None

    @property
    def hostnames(self):
        if self.host is not None:
            return self.host.hostnames
        elif self.service is not None:
            return self.service.host.hostnames
        raise ValueError("Vulnerability has no service nor host")

    @declared_attr
    def service(self):
        return relationship('Service', backref=backref("vulnerabilitiesGeneric", cascade="all, delete-orphan"))


class Vulnerability(VulnerabilityGeneric):
    __tablename__ = None

    @declared_attr
    def service_id(self):
        return VulnerabilityGeneric.__table__.c.get('service_id',
                                                    Column(Integer,
                                                           db.ForeignKey('service.id', ondelete='CASCADE'),
                                                           index=True))

    @declared_attr
    def service(self):
        return relationship('Service', backref=backref("vulnerabilities", cascade="all, delete-orphan"))

    @property
    def parent(self):
        return self.host or self.service

    __mapper_args__ = {
        'polymorphic_identity': VulnerabilityGeneric.VULN_TYPES[0]
    }


class VulnerabilityWeb(VulnerabilityGeneric):
    __tablename__ = None

    def __init__(self, *args, **kwargs):
        # Sanitize some fields on creation
        if 'request' in kwargs:
            kwargs['request'] = ''.join([x for x in kwargs['request'] if x in string.printable])
        if 'response' in kwargs:
            kwargs['response'] = ''.join([x for x in kwargs['response'] if x in string.printable])
        super().__init__(*args, **kwargs)

    @declared_attr
    def service_id(self):
        return VulnerabilityGeneric.__table__.c.get(
            'service_id', Column(Integer, db.ForeignKey('service.id', ondelete='CASCADE'),
                                 nullable=False))

    @declared_attr
    def service(self):
        return relationship('Service', backref=backref("vulnerabilities_web", cascade="all, delete-orphan"))

    @property
    def parent(self):
        return self.service

    @property
    def hostnames(self):
        return self.service.host.hostnames

    __mapper_args__ = {
        'polymorphic_identity': VulnerabilityGeneric.VULN_TYPES[1]
    }


class VulnerabilityCode(VulnerabilityGeneric):
    __tablename__ = None
    code = BlankColumn(Text)
    start_line = Column(Integer, nullable=True)
    end_line = Column(Integer, nullable=True)

    source_code_id = Column(Integer, ForeignKey(SourceCode.id, ondelete='CASCADE'), index=True)
    source_code = relationship(
        SourceCode,
        backref='vulnerabilities',
        foreign_keys=[source_code_id]
    )

    __mapper_args__ = {
        'polymorphic_identity': VulnerabilityGeneric.VULN_TYPES[2]
    }

    @property
    def hostnames(self):
        return []

    @property
    def parent(self):
        return self.source_code


class ReferenceTemplate(Metadata):
    __tablename__ = 'reference_template'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    __table_args__ = (
        UniqueConstraint('name', name='uix_reference_template_name'),
    )

    def __init__(self, name=None, **kwargs):
        super().__init__(name=name, **kwargs)


class Reference(Metadata):
    __tablename__ = 'reference'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)
    type = Column(Enum(*REFERENCE_TYPES, name='reference_types'), default='other')

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref("references", cascade="all, delete-orphan"),
    )

    __table_args__ = (
        UniqueConstraint('name', 'type', 'workspace_id',
                         name='uix_reference_name_type_vulnerability_workspace'),
    )

    def __init__(self, name=None, workspace_id=None, **kwargs):
        super().__init__(name=name, workspace_id=workspace_id, **kwargs)

    def __str__(self):
        return f'{self.name}'

    @property
    def parent(self):
        # TODO: fix this property
        return


class VulnerabilityReference(Metadata):
    __tablename__ = 'vulnerability_reference'
    __table_args__ = (
        UniqueConstraint(
            'name', 'type', 'vulnerability_id',
            name='uix_vulnerability_reference_table_vuln_id_name_type'),
        Index('ix_vulnerability_reference_vulnerability_id', 'vulnerability_id'),
    )
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)
    type = Column(Enum(*REFERENCE_TYPES, name='reference_types'), default='other')

    vulnerability_id = Column(Integer, ForeignKey('vulnerability.id', ondelete="CASCADE"), nullable=False)

    def __str__(self):
        return f'{self.name}'

    @property
    def parent(self):
        # TODO: fix this property
        return


class OWASP(Metadata):
    __tablename__ = 'owasp'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text, unique=True)

    vulnerabilities = relationship('VulnerabilityWeb', secondary=owasp_vulnerability_association)


class ReferenceVulnerabilityAssociation(db.Model):
    __tablename__ = 'reference_vulnerability_association'
    __table_args__ = (
        Index('ix_reference_vulnerability_association_vulnerability_id', 'vulnerability_id'),
    )

    vulnerability_id = Column(Integer, ForeignKey('vulnerability.id', ondelete="CASCADE"), primary_key=True)
    reference_id = Column(Integer, ForeignKey('reference.id', ondelete="CASCADE"), primary_key=True)

    reference = relationship("Reference",
                             backref=backref("reference_associations", cascade="all, delete-orphan"),
                             foreign_keys=[reference_id])
    vulnerability = relationship("Vulnerability",
                                 backref=backref("reference_vulnerability_associations", cascade="all, delete-orphan"),
                                 foreign_keys=[vulnerability_id])


class PolicyViolationVulnerabilityAssociation(db.Model):
    __tablename__ = 'policy_violation_vulnerability_association'

    vulnerability_id = Column(Integer, ForeignKey('vulnerability.id', ondelete="CASCADE"), primary_key=True)
    policy_violation_id = Column(Integer, ForeignKey('policy_violation.id', ondelete="CASCADE"), primary_key=True)

    policy_violation = relationship("PolicyViolation",
                                    backref=backref("policy_violation_associations", cascade="all, delete-orphan"),
                                    foreign_keys=[policy_violation_id])
    vulnerability = relationship("Vulnerability",
                                 backref=backref("policy_violation_vulnerability_associations",
                                                 cascade="all, delete-orphan"),
                                 foreign_keys=[vulnerability_id])


class ReferenceTemplateVulnerabilityAssociation(db.Model):
    __tablename__ = 'reference_template_vulnerability_association'

    vulnerability_id = Column(Integer, ForeignKey('vulnerability_template.id', ondelete='CASCADE'), primary_key=True)
    reference_id = Column(Integer, ForeignKey('reference_template.id'), primary_key=True)

    reference = relationship(
        "ReferenceTemplate",
        foreign_keys=[reference_id],
        backref=backref('reference_template_associations', cascade="all, delete-orphan")
    )
    vulnerability = relationship(
        "VulnerabilityTemplate",
        foreign_keys=[vulnerability_id],
        backref=backref('reference_template_vulnerability_associations', cascade="all, delete-orphan")
    )


class PolicyViolationTemplateVulnerabilityAssociation(db.Model):
    __tablename__ = 'policy_violation_template_vulnerability_association'

    vulnerability_id = Column(Integer, ForeignKey('vulnerability_template.id', ondelete='CASCADE'), primary_key=True)
    policy_violation_id = Column(Integer, ForeignKey('policy_violation_template.id'), primary_key=True)

    policy_violation = relationship("PolicyViolationTemplate",
                                    backref=backref("policy_violation_template_associations",
                                                    cascade="all, delete-orphan"),
                                    foreign_keys=[policy_violation_id])
    vulnerability = relationship("VulnerabilityTemplate",
                                 backref=backref("policy_violation_template_vulnerability_associations",
                                                 cascade="all, delete-orphan"),
                                 foreign_keys=[vulnerability_id])


class PolicyViolationTemplate(Metadata):
    __tablename__ = 'policy_violation_template'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    __table_args__ = (
        UniqueConstraint('name', name='uix_policy_violation_template_name'),
    )

    def __init__(self, name=None, **kwargs):
        super().__init__(name=name, **kwargs)


class PolicyViolation(Metadata):
    __tablename__ = 'policy_violation'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    workspace_id = Column(
        Integer,
        ForeignKey('workspace.id', ondelete='CASCADE'),
        index=True,
        nullable=False
    )
    workspace = relationship(
        'Workspace',
        backref=backref("policy_violations", cascade="all, delete-orphan"),
        foreign_keys=[workspace_id],
    )

    __table_args__ = (
        UniqueConstraint('name', 'workspace_id', name='uix_policy_violation_template_name_vulnerability_workspace'),
    )

    def __init__(self, name=None, workspace_id=None, **kwargs):
        super().__init__(name=name, workspace_id=workspace_id, **kwargs)

    @property
    def parent(self):
        # TODO: Fix this property
        return


class Credential(Metadata):
    __tablename__ = 'credential'
    id = Column(Integer, primary_key=True)
    password = NonBlankColumn(Text, nullable=False)
    username = NonBlankColumn(Text, nullable=False)
    endpoint = Column(Text, default='')
    leak_date = Column(DateTime)
    owned = Column(Boolean, default=False)

    vulnerabilities = relationship("VulnerabilityGeneric",
                                   secondary='association_table_vulnerabilities_credentials',
                                   back_populates='credentials',
                                   lazy='selectin')

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship('Workspace', backref=backref('credentials', passive_deletes=True),
                            foreign_keys=[workspace_id], )

    __table_args__ = (
        UniqueConstraint('username', 'password', 'endpoint', 'workspace_id',
                         name='uix_credential_username_password_endpoint_workspace'),
        Index('ix_credential_leak_date_workspace_id', leak_date, workspace_id),
        Index('ix_credential_leak_date', leak_date),
    )

    @property
    def parent(self):
        return


association_workspace_and_users_table = Table(
    'workspace_permission_association',
    db.Model.metadata,
    Column('workspace_id', Integer, ForeignKey('workspace.id', ondelete='CASCADE')),
    Column('user_id', Integer, ForeignKey('faraday_user.id')),
    UniqueConstraint('workspace_id', 'user_id', name='uix_workspace_permission_workspace_user'),
)


executive_report_workspace_table = Table(
    "executive_report_workspace_table",
    db.Model.metadata,
    Column("workspace_id", Integer, ForeignKey("workspace.id", ondelete="CASCADE")),
    Column("executive_report_id", Integer, ForeignKey("executive_report.id", ondelete="CASCADE")),
)


def _return_last_30_days() -> list:
    """The last 30 days as ISO dates, oldest first: the order the risk history job appends in."""
    today = date.today()
    last_30_days = [today - timedelta(days=i) for i in range(29, -1, -1)]
    last_30_days = [day.isoformat() for day in last_30_days]
    return last_30_days


def _empty_risk_history() -> list:
    return [{"date": day, "risk": 0} for day in _return_last_30_days()]


class RiskScoreProfile(Metadata):
    """A reusable, named set of risk score calculation values, assignable to workspaces.

    ``creator``/``creator_id`` (from ``Metadata``) serve as the profile's "author" for the
    authoring/edit-lock rules: only an instance admin or the profile's own author (when they
    hold the workspace_admin role) may edit/delete it, and only while unused by any workspace.
    MAX_RISK/MULTIPLIER_CAP/RISK_SEVERITY_THRESHOLDS are NOT part of this model: they remain
    hardcoded invariants in faraday/enrichment/enrichment.py regardless of the active profile.
    """
    __tablename__ = 'risk_score_profile'

    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text, unique=True)
    description = BlankColumn(Text)
    is_system_default = Column(Boolean, nullable=False, default=False)

    severity_base_critical = Column(Float, nullable=False)
    severity_base_high = Column(Float, nullable=False)
    severity_base_medium = Column(Float, nullable=False)
    severity_base_low = Column(Float, nullable=False)
    severity_base_informational = Column(Float, nullable=False)

    confirmed_multiplier = Column(Float, nullable=False)
    cisa_multiplier = Column(Float, nullable=False)
    exploit_multiplier = Column(Float, nullable=False)
    trending_multiplier = Column(Float, nullable=False)
    internet_facing_multiplier = Column(Float, nullable=False)
    attack_vector_multiplier = Column(Float, nullable=False)
    important_host_multiplier = Column(Float, nullable=False)

    def severity_base(self) -> dict:
        return {
            'critical': self.severity_base_critical,
            'high': self.severity_base_high,
            'medium': self.severity_base_medium,
            'low': self.severity_base_low,
            'informational': self.severity_base_informational,
        }

    def __repr__(self):
        return f"<RiskScoreProfile: {self.name}>"


class Workspace(Metadata):
    __tablename__ = 'workspace'

    NAME = "name"
    CVE = "cve"
    GROUP_BY = [NAME, CVE]

    LEVENSHTEIN = "levenshtein"
    SENTENCE_TRANSFORMER = "sentence_transformer"
    GROUP_ALGORITHM = [LEVENSHTEIN, SENTENCE_TRANSFORMER]

    id = Column(Integer, primary_key=True)
    customer = BlankColumn(String(250))  # TBI
    description = BlankColumn(Text)
    active = Column(Boolean(), nullable=False, default=True)  # TBI
    readonly = Column(Boolean(), nullable=False, default=False)  # TBI
    end_date = Column(DateTime(), nullable=True)
    name = NonBlankColumn(String(250), unique=True, nullable=False)
    public = Column(Boolean(), nullable=False, default=False)  # TBI
    start_date = Column(DateTime(), nullable=True)
    risk_history_total = Column(JSONType(), nullable=False, default=_empty_risk_history)
    risk_history_avg = Column(JSONType(), nullable=False, default=_empty_risk_history)

    credential_count = _make_generic_count_property('workspace', 'credential')
    last_run_agent_date = query_expression()

    force_lowercase_assets = Column(Boolean, nullable=False, default=False)

    group_by = Column(Enum(*GROUP_BY, name='group_by'), nullable=True)
    group_algorithm = Column(Enum(*GROUP_ALGORITHM, name='group_algorithm'), nullable=True)
    group_threshold = Column(Integer, nullable=True)

    risk_score_profile_id = Column(Integer, ForeignKey('risk_score_profile.id'), index=True, nullable=False)
    risk_score_profile = relationship('RiskScoreProfile', foreign_keys=[risk_score_profile_id])

    # Stats

    host_count = Column(Integer, nullable=False, default=0)
    host_confirmed_count = Column(Integer, nullable=False, default=0)
    host_notclosed_count = Column(Integer, nullable=False, default=0)
    host_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    open_service_count = Column(Integer, nullable=False, default=0)
    total_service_count = Column(Integer, nullable=False, default=0)
    service_confirmed_count = Column(Integer, nullable=False, default=0)
    service_notclosed_count = Column(Integer, nullable=False, default=0)
    service_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)

    # Total by vuln type

    vulnerability_web_count = Column(Integer, nullable=False, default=0)
    vulnerability_code_count = Column(Integer, nullable=False, default=0)
    vulnerability_standard_count = Column(Integer, nullable=False, default=0)

    # Total by vuln status

    vulnerability_open_count = Column(Integer, nullable=False, default=0)
    vulnerability_re_opened_count = Column(Integer, nullable=False, default=0)
    vulnerability_risk_accepted_count = Column(Integer, nullable=False, default=0)
    vulnerability_closed_count = Column(Integer, nullable=False, default=0)

    # Total by dashboard filters

    vulnerability_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_total_count = Column(Integer, nullable=False, default=0)

    # Total by severity

    vulnerability_high_count = Column(Integer, nullable=False, default=0)
    vulnerability_critical_count = Column(Integer, nullable=False, default=0)
    vulnerability_medium_count = Column(Integer, nullable=False, default=0)
    vulnerability_low_count = Column(Integer, nullable=False, default=0)
    vulnerability_informational_count = Column(Integer, nullable=False, default=0)
    vulnerability_unclassified_count = Column(Integer, nullable=False, default=0)

    # Confirmed by vuln type

    vulnerability_web_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_code_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_standard_confirmed_count = Column(Integer, nullable=False, default=0)

    # Confirmed by status

    vulnerability_open_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_re_opened_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_risk_accepted_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_closed_confirmed_count = Column(Integer, nullable=False, default=0)

    # Confirmed by severity

    vulnerability_high_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_critical_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_medium_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_low_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_informational_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_unclassified_confirmed_count = Column(Integer, nullable=False, default=0)

    # Not closed by vuln type

    vulnerability_web_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_code_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_standard_notclosed_count = Column(Integer, nullable=False, default=0)

    # Not closed by severity

    vulnerability_high_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_critical_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_medium_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_low_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_informational_notclosed_count = Column(Integer, nullable=False, default=0)
    vulnerability_unclassified_notclosed_count = Column(Integer, nullable=False, default=0)

    # Confirmed and not closed by vuln type:

    vulnerability_web_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_code_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_standard_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)

    # Confirmed and not closed by severity:

    vulnerability_high_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_critical_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_medium_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_low_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_informational_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)
    vulnerability_unclassified_notclosed_confirmed_count = Column(Integer, nullable=False, default=0)

    # False positives. They are always closed, so there are no "not closed" or by status variants.

    host_false_positive_count = Column(Integer, nullable=False, default=0)
    service_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_web_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_code_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_standard_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_high_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_critical_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_medium_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_low_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_informational_false_positive_count = Column(Integer, nullable=False, default=0)
    vulnerability_unclassified_false_positive_count = Column(Integer, nullable=False, default=0)

    # Triage backlog: vulns nobody reviewed yet

    vulnerability_triage_pending_count = Column(Integer, nullable=False, default=0)

    importance = Column(Integer, default=0)

    reports = relationship(
        'ExecutiveReport',
        secondary=executive_report_workspace_table,
        back_populates='workspaces',
        cascade='delete'
    )

    allowed_users = relationship(
        'User',
        secondary=association_workspace_and_users_table,
        back_populates="workspaces"
    )

    @classmethod
    def query_with_count(cls, confirmed, active=True, readonly=None, workspace_name=None):
        """
        Add count fields to the query.

        If confirmed is True/False, it will only show the count for confirmed / not confirmed
        vulnerabilities. Otherwise, it will show the count of all of them
        """
        query = """
                SELECT
                (SELECT COUNT(credential.id) AS count_1
                    FROM credential
                    WHERE credential.workspace_id = workspace.id
                ) AS credentials_count,
                (SELECT COUNT(host.id) AS count_2
                    FROM host
                    WHERE host.workspace_id = workspace.id
                ) AS host_count,
                (SELECT GREATEST(
                    (SELECT executor.last_run
                        FROM executor
                        JOIN agent_execution ON executor.id = agent_execution.executor_id
                        WHERE executor.last_run is not null and
                        agent_execution.workspace_id = workspace.id
                        ORDER BY agent_execution.create_date DESC
                        LIMIT 1
                    ),
                    (SELECT MAX(cloud_agent_execution.last_run)
                        FROM cloud_agent_execution
                        WHERE cloud_agent_execution.workspace_id = workspace.id
                    )
                )) AS last_run_agent_date,
                p_4.count_3 as open_services,
                p_4.count_4 as total_service_count,
                p_5.count_5 as vulnerability_web_count,
                p_5.count_6 as vulnerability_code_count,
                p_5.count_7 as vulnerability_standard_count,
                p_5.count_8 as vulnerability_total_count,
                p_5.count_9 as vulnerability_critical_count,
                p_5.count_10 as vulnerability_high_count,
                p_5.count_11 as vulnerability_medium_count,
                p_5.count_12 as vulnerability_low_count,
                p_5.count_13 as vulnerability_informational_count,
                p_5.count_14 as vulnerability_unclassified_count,
                p_5.count_15 as vulnerability_open_count,
                p_5.count_16 as vulnerability_confirmed_count,
                p_5.count_17 as vulnerability_closed_count,
                p_5.count_18 as vulnerability_web_confirmed_count,
                p_5.count_19 as vulnerability_web_closed_count,
                p_5.count_20 as vulnerability_confirmed_and_not_closed_count,
                p_5.count_21 as vulnerability_web_confirmed_and_not_closed_count,
                workspace.create_date AS workspace_create_date,
                workspace.update_date AS workspace_update_date,
                workspace.id AS workspace_id,
                workspace.customer AS workspace_customer,
                workspace.description AS workspace_description,
                workspace.active AS workspace_active,
                workspace.readonly AS workspace_readonly,
                workspace.end_date AS workspace_end_date,
                workspace.name AS workspace_name,
                workspace.public AS workspace_public,
                workspace.start_date AS workspace_start_date,
                workspace.update_user_id AS workspace_update_user_id,
                workspace.creator_id AS workspace_creator_id,
                (SELECT {concat_func}(scope.name, ',') FROM scope where scope.workspace_id=workspace.id) as scope_raw
            FROM workspace
            LEFT JOIN (SELECT w.id as wid,
             COUNT(case when service.id IS NOT NULL and service.status = 'open' then 1 else null end) as count_3,
              COUNT(case when service.id IS NOT NULL then 1 else null end) AS count_4
                    FROM service
                    RIGHT JOIN workspace w ON service.workspace_id = w.id
                    GROUP BY w.id
                ) AS p_4 ON p_4.wid = workspace.id
            LEFT JOIN (SELECT w.id as w_id,
             COUNT(case when vulnerability.type = 'vulnerability_web' then 1 else null end) as count_5,
             COUNT(case when vulnerability.type = 'vulnerability_code' then 1 else null end) AS count_6,
             COUNT(case when vulnerability.type = 'vulnerability' then 1 else null end) as count_7,
             COUNT(case when vulnerability.id IS NOT NULL then 1 else null end) AS count_8,
             COUNT(case when vulnerability.severity = 'critical' then 1 else null end) as count_9,
             COUNT(case when vulnerability.severity = 'high' then 1 else null end) as count_10,
             COUNT(case when vulnerability.severity = 'medium' then 1 else null end) as count_11,
             COUNT(case when vulnerability.severity = 'low' then 1 else null end) as count_12,
             COUNT(case when vulnerability.severity = 'informational' then 1 else null end) as count_13,
             COUNT(case when vulnerability.severity = 'unclassified' then 1 else null end) as count_14,
             COUNT(case when vulnerability.status = 'open' OR vulnerability.status='re-opened' then 1 else null end) as count_15,
             COUNT(case when vulnerability.confirmed is True then 1 else null end) as count_16,
             COUNT(case when vulnerability.status = 'closed' then 1 else null end) as count_17,
             COUNT(case when vulnerability.type = 'vulnerability_web' AND vulnerability.confirmed is True then 1 else null end) as count_18,
             COUNT(case when vulnerability.type = 'vulnerability_web' AND vulnerability.status = 'closed' then 1 else null end) as count_19,
             COUNT(case when vulnerability.confirmed is True AND vulnerability.status != 'closed' then 1 else null end) as count_20,
             COUNT(case when vulnerability.type = 'vulnerability_web' AND vulnerability.confirmed is True AND vulnerability.status != 'closed' then 1 else null end) as count_21
                    FROM vulnerability
                    RIGHT JOIN workspace w ON vulnerability.workspace_id = w.id
                    WHERE 1=1 {0}
                    GROUP BY w.id
                ) AS p_5 ON p_5.w_id = workspace.id
        """
        concat_func = 'group_concat' if db.engine.dialect.name == 'sqlite' else 'string_agg'
        filters = []
        params = {}

        confirmed_vuln_filter = ''
        if confirmed is not None:
            if confirmed:
                confirmed_vuln_filter = " AND vulnerability.confirmed "
            else:
                confirmed_vuln_filter = " AND NOT vulnerability.confirmed "
        query = query.format(confirmed_vuln_filter, concat_func=concat_func)

        if active is not None:
            filters.append(" workspace.active = :active ")
            params['active'] = active
        if readonly is not None:
            filters.append(" workspace.readonly = :readonly ")
            params['readonly'] = readonly
        if workspace_name:
            filters.append(" workspace.name = :workspace_name ")
            params['workspace_name'] = workspace_name
        if filters:
            query += ' WHERE ' + ' AND '.join(filters)
        # query += " GROUP BY workspace.id "
        query += " ORDER BY workspace.name ASC"

        return db.session.execute(text(query), params).mappings()

    def set_scope(self, new_scope):
        return set_children_objects(self, new_scope,
                                    parent_field='scope',
                                    child_field='name',
                                    workspaced=False)

    def activate(self):
        # if Checks active count
        if not self.active:
            self.active = True
            return True
        return False
        # else:
        # raise Cannot exceed or return false

    def deactivate(self):
        if self.active is not False:
            self.active = False
            return True
        return False

    def change_readonly(self):
        self.readonly = not self.readonly


class Scope(Metadata):
    __tablename__ = 'scope'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    workspace_id = Column(
        Integer,
        ForeignKey('workspace.id', ondelete='CASCADE'),
        index=True,
        nullable=False
    )

    workspace = relationship(
        'Workspace',
        backref=backref('scope', cascade="all, delete-orphan"),
        foreign_keys=[workspace_id],
    )

    __table_args__ = (
        UniqueConstraint('name', 'workspace_id', name='uix_scope_name_workspace'),
    )

    @property
    def parent(self):
        return


class WorkspacePermission(db.Model):
    __tablename__ = "workspace_permission_association"
    __table_args__ = {'extend_existing': True}
    id = Column(Integer, primary_key=True)
    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), nullable=False)
    workspace = relationship('Workspace')

    user_id = Column(Integer, ForeignKey('faraday_user.id'), nullable=False)
    user = relationship('User', foreign_keys=[user_id])

    @property
    def parent(self):
        return


def get(workspace_name):
    return db.session.query(Workspace).filter_by(name=workspace_name).first()


roles_users = db.Table('roles_users',
                       db.Column('user_id', db.Integer(), db.ForeignKey('faraday_user.id')),
                       db.Column('role_id', db.Integer(), db.ForeignKey('faraday_role.id')))


class Role(Metadata, RoleMixin):
    __tablename__ = 'faraday_role'
    id = db.Column(db.Integer(), primary_key=True)
    name = db.Column(db.String(80), unique=True)
    weight = db.Column(db.Integer(), nullable=False, default=100)
    custom = db.Column(db.Boolean(), nullable=False, default=True)
    description = db.Column(db.String(280))


class UserToken(Metadata):
    __tablename__ = 'user_token'
    GITLAB_SCOPE = 'gitlab'
    SCHEDULER_SCOPE = 'scheduler'
    SERVICE_DESK_SCOPE = 'service_desk'
    JIRA_SCOPE = 'jira'
    GLOBAL_SCOPE = 'global'
    SCOPES = [GITLAB_SCOPE, SERVICE_DESK_SCOPE, SCHEDULER_SCOPE, JIRA_SCOPE, GLOBAL_SCOPE]

    id = Column(Integer(), primary_key=True)

    user_id = Column(Integer, ForeignKey('faraday_user.id', ondelete='CASCADE'), index=True, nullable=False)
    user = relationship('User',
                        backref=backref('user_tokens', cascade="all, delete-orphan", passive_deletes=True),
                        foreign_keys=[user_id])

    token = Column(String(), nullable=False, unique=True)
    alias = Column(String(), nullable=False)
    expires_at = Column(DateTime(), nullable=True)
    scope = Column(Enum(*SCOPES, name='token_scopes'), nullable=False, default="gitlab")
    revoked = Column(Boolean(), default=False, nullable=False)
    hide = Column(Boolean(), default=False, nullable=False)

    @hybrid_property
    def expired(self):
        return self.expires_at is not None and self.expires_at < datetime.utcnow()

    @expired.expression
    def expired(cls):
        return case(
            (cls.expires_at != None, cls.expires_at < datetime.utcnow()),  # noqa E711
            else_=False
        )


class User(db.Model, UserMixin):
    __tablename__ = 'faraday_user'
    ADMIN_ROLE = 'admin'
    PENTESTER_ROLE = 'pentester'
    ASSET_OWNER_ROLE = 'asset_owner'
    CLIENT_ROLE = 'client'
    WORKSPACE_ADMIN_ROLE = 'workspace_admin'
    ROLES = [ADMIN_ROLE, PENTESTER_ROLE, ASSET_OWNER_ROLE, CLIENT_ROLE, WORKSPACE_ADMIN_ROLE]
    OTP_STATES = ["disabled", "requested", "confirmed"]
    USER_TYPES = [LDAP_TYPE, LOCAL_TYPE, SAML_TYPE]

    id = Column(Integer, primary_key=True)
    username = NonBlankColumn(String(255), unique=True)
    password = Column(String(255), nullable=True)
    email = Column(String(255), unique=True, nullable=True)  # TBI
    name = BlankColumn(String(255))  # TBI
    last_login_at = Column(DateTime())  # flask-security
    current_login_at = Column(DateTime())  # flask-security
    last_login_ip = BlankColumn(String(100))  # flask-security
    current_login_ip = BlankColumn(String(100))  # flask-security
    login_count = Column(Integer)  # flask-security
    active = Column(Boolean(), default=True, nullable=False)  # TBI flask-security
    confirmed_at = Column(DateTime())
    _otp_secret = Column(
        String(32),
        name="otp_secret", nullable=True
    )
    state_otp = Column(Enum(*OTP_STATES, name='user_otp_states'), nullable=False, default="disabled")
    preferences = Column(JSONType, nullable=True, default={})
    fs_uniquifier = Column(String(64), unique=True, nullable=False)  # flask-security

    # Personal default risk score profile (Admin/Workspace Administrator only). Auto-assigned
    # to workspaces this user creates; falls back to the system default profile when unset.
    # use_alter=True breaks the circular FK dependency between this table and
    # risk_score_profile (whose creator_id/update_user_id point back at faraday_user).
    default_risk_score_profile_id = Column(
        Integer,
        ForeignKey(
            'risk_score_profile.id', ondelete='SET NULL', use_alter=True,
            name='faraday_user_default_risk_score_profile_id_fkey',
        ),
        nullable=True,
    )
    default_risk_score_profile = relationship('RiskScoreProfile', foreign_keys=[default_risk_score_profile_id])

    roles = db.relationship('Role', secondary=roles_users, backref='users')
    user_type = Column(Enum(*USER_TYPES, name='user_types'), nullable=False, default=LOCAL_TYPE)

    @property
    def roles_list(self):
        return [role.name for role in self.roles]

    workspaces = relationship(
        'Workspace',
        secondary=association_workspace_and_users_table,
        back_populates="allowed_users",
    )

    copilot_enabled = Column(Boolean(), default=False, nullable=False, server_default='false')
    session_id = Column(String(64), unique=True)

    def __repr__(self):
        return f"<{'LDAP ' if self.user_type == LDAP_TYPE else ''}User: {self.username}>"

    def get_security_payload(self):
        return {
            "username": self.username,
            "name": self.username,
            "email": self.email,
            "roles": self.roles_list,
        }

    def get_token(self, expires_in=None):
        """Login token. ``expires_in`` (seconds) overrides api_token_expiration for
        tokens handed to a service for a short task."""
        user_id = self.fs_uniquifier
        hashed_data = hash_data(self.password) if self.password else None
        iat = int(time.time())
        exp = iat + int(faraday_server.api_token_expiration if expires_in is None else expires_in)
        jwt_data = {'user_id': user_id, "validation_check": hashed_data, 'iat': iat, 'exp': exp}

        return jwt.encode(jwt_data, app.config['SECRET_KEY'], algorithm="HS512")


class File(Metadata):
    __tablename__ = 'file'

    id = Column(Integer, autoincrement=True, primary_key=True)
    name = BlankColumn(Text)  # TODO migration: check why blank is allowed
    filename = NonBlankColumn(Text)
    description = BlankColumn(Text)
    content = Column(UploadedFileField(upload_type=FaradayUploadedFile), nullable=False)  # plain attached file
    object_id = Column(Integer, nullable=False)
    object_type = Column(Enum(*OBJECT_TYPES, name='object_types'), nullable=False)


class UserAvatar(Metadata):
    __tablename__ = 'user_avatar'

    id = Column(Integer, autoincrement=True, primary_key=True)
    name = BlankColumn(Text, unique=True)
    # photo field will automatically generate thumbnail
    # if the file is a valid image
    photo = Column(UploadedFileField(upload_type=FaradayUploadedFile))
    user_id = Column('user_id', Integer(), ForeignKey('faraday_user.id'))
    user = relationship('User', foreign_keys=[user_id])


class MethodologyTemplate(Metadata):
    # TODO: reset template_id in methodologies when deleting meth template
    __tablename__ = 'methodology_template'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)


class Methodology(Metadata):
    # TODO: add unique constraint -> name, workspace
    __tablename__ = 'methodology'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    template = relationship(
        'MethodologyTemplate',
        backref=backref('methodologies')
    )
    template_id = Column(
        Integer,
        ForeignKey('methodology_template.id', ondelete="SET NULL"),
        index=True,
        nullable=True,
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        backref=backref('methodologies', cascade="all, delete-orphan"),
    )

    @property
    def parent(self):
        return


project_task_user_association = db.Table('project_task_user_association',
                                         db.Column('task_id', db.Integer(), db.ForeignKey('project_task.id')),
                                         db.Column('user_id', db.Integer(),
                                                   db.ForeignKey('faraday_user.id', ondelete='CASCADE'))
                                         )

task_dependencies_association = db.Table('task_dependencies_association',
                                         db.Column('task_id', db.Integer(), db.ForeignKey('project_task.id')),
                                         db.Column('task_dependency_id', db.Integer(),
                                                   db.ForeignKey('project_task.id', ondelete='CASCADE'))
                                         )

vulnerabilities_related_association = db.Table(
    'vulnerabilities_related_association',
    db.Column('task_id', db.Integer(),
              db.ForeignKey('project_task.id'),
              primary_key=True),
    db.Column('vulnerability_id', db.Integer(),
              db.ForeignKey('vulnerability.id', ondelete='CASCADE'),
              primary_key=True),
    Index('ix_vulnerabilities_related_association_vulnerability_id', 'vulnerability_id'),
)


class PlannerProject(Metadata):
    __tablename__ = 'planner_project'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text)

    @property
    def parent(self):
        return

    @property
    def start_date(self):
        if self.tasks:
            if all(x.type == 'milestone' for x in self.tasks):
                return None
            return min(x.start_date for x in self.tasks if x.start_date is not None)

    @property
    def end_date(self):
        if self.tasks:
            return max(x.end_date for x in self.tasks if x.end_date is not None)


class ProjectTask(Metadata):

    TASK_STATUS_NEW = 'new'
    TASK_STATUS_REVIEW = 'review'
    TASK_STATUS_COMPLETED = 'completed'
    TASK_STATUS_IN_PROGRESS = 'in progress'

    STATUSES = [
        TASK_STATUS_NEW,
        TASK_STATUS_REVIEW,
        TASK_STATUS_COMPLETED,
        TASK_STATUS_IN_PROGRESS,
    ]

    NORMAL_TASK = 'task'
    MILESTONE = 'milestone'

    TASK_TYPES = [
        NORMAL_TASK,
        MILESTONE
    ]

    __tablename__ = 'project_task'
    id = Column(Integer, primary_key=True)

    name = Column(String, nullable=False, default='')
    description = Column(String, nullable=True)
    start_date = Column(DateTime, nullable=True)
    end_date = Column(DateTime, nullable=True)
    status = Column(Enum(*STATUSES, name='project_task_statuses'), nullable=True)
    type = Column(Enum(*TASK_TYPES, name='project_task_types'), nullable=False)

    users_assigned = relationship(
        "User",
        secondary="project_task_user_association")

    task_dependencies = relationship(
        "ProjectTask",
        secondary="task_dependencies_association",
        primaryjoin=id == task_dependencies_association.c.task_id,
        secondaryjoin=id == task_dependencies_association.c.task_dependency_id
    )

    vulnerabilities_related = relationship(
        "VulnerabilityGeneric",
        secondary="vulnerabilities_related_association",
    )

    project_id = Column(
        Integer,
        ForeignKey('planner_project.id'),
        index=True,
        nullable=False,
    )
    project = relationship(
        'PlannerProject',
        backref=backref('tasks', cascade="all, delete-orphan")
    )

    @property
    def parent(self):
        return None


class License(Metadata):
    __tablename__ = 'license'
    id = Column(Integer, primary_key=True)
    product = NonBlankColumn(Text)
    start_date = Column(DateTime, nullable=False)
    end_date = Column(DateTime, nullable=False)

    type = BlankColumn(Text)
    notes = BlankColumn(Text)

    __table_args__ = (
        UniqueConstraint('product', 'start_date', 'end_date', name='uix_license_product_start_end_dates'),
    )


class Tag(Metadata):
    __tablename__ = 'tag'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text, unique=True)
    slug = NonBlankColumn(Text, unique=True)


class TagObject(db.Model):
    __tablename__ = 'tag_object'
    id = Column(Integer, primary_key=True)

    object_id = Column(Integer, nullable=False)
    object_type = Column(Enum(*OBJECT_TYPES, name='object_types'), nullable=False)

    tag = relationship('Tag', backref='tagged_objects')
    tag_id = Column(Integer, ForeignKey('tag.id'), index=True)

    __table_args__ = (
        # Enables fast lookup: "all tags for objects of type X with id IN (...)"
        Index('ix_tag_object_type_object_id', 'object_type', 'object_id'),
    )


class CWE(Metadata):
    __tablename__ = 'cwe'
    id = Column(Integer, primary_key=True)
    name = NonBlankColumn(Text, unique=True)

    vulnerabilities = relationship('Vulnerability', secondary=cwe_vulnerability_association)


class Comment(Metadata):
    __tablename__ = 'comment'
    id = Column(Integer, primary_key=True)
    comment_type = Column(Enum(*COMMENT_TYPES, name='comment_types'), nullable=False, default='user')

    text = BlankColumn(Text)

    reply_to_id = Column(Integer, ForeignKey('comment.id', ondelete='SET NULL'))
    reply_to = relationship(
        'Comment',
        remote_side=[id],
        foreign_keys=[reply_to_id]
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=True)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('comments', cascade="all, delete-orphan"),
    )

    object_id = Column(Integer, nullable=False)
    object_type = Column(Enum(*OBJECT_TYPES, name='object_types'), nullable=False)

    @property
    def parent(self):
        return


class ExecutiveReport(Metadata):
    STATUSES = [
        'created',
        'error',
        'processing',
    ]
    __tablename__ = 'executive_report'
    id = Column(Integer, primary_key=True)

    grouped = Column(Boolean, nullable=False, default=False)
    name = NonBlankColumn(Text, index=True)
    status = Column(Enum(*STATUSES, name='executive_report_statuses'), nullable=False, default='processing')
    template_name = NonBlankColumn(Text)

    conclusions = BlankColumn(Text)
    enterprise = BlankColumn(Text)
    objectives = BlankColumn(Text)
    recommendations = BlankColumn(Text)
    scope = BlankColumn(Text)
    summary = BlankColumn(Text)
    title = BlankColumn(Text)
    confirmed = Column(Boolean, nullable=False, default=False)
    vuln_count = Column(Integer, default=0)  # saves the amount of vulns when the report was generated.
    markdown = Column(Boolean, default=False, nullable=False)
    duplicate_detection = Column(Boolean, default=False, nullable=False)
    border_size = Column(Integer, default=3, nullable=True)
    advanced_filter = Column(Boolean, default=False, nullable=False)
    advanced_filter_parsed = Column(Text, nullable=False, default="")
    sections_metadata = Column(JSONType, nullable=False, default=dict)

    workspaces = relationship(
        'Workspace',
        secondary=executive_report_workspace_table,
        back_populates='reports'
    )
    tags = relationship(
        "Tag",
        secondary="tag_object",
        primaryjoin="and_(TagObject.object_id==ExecutiveReport.id, TagObject.object_type=='executive_report')",
        collection_class=set,
    )
    filter = Column(JSONType, nullable=True, default=[])

    @property
    def parent(self):
        return

    @property
    def attachments(self):
        return db.session.query(File).filter_by(
            object_id=self.id,
            object_type='executive_report'
        )


class ObjectType(db.Model):
    __tablename__ = 'object_type'
    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)


class EventType(db.Model):
    __tablename__ = 'event_type'
    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    async_event = Column(Boolean, default=False)
    enabled = Column(Boolean, default=True)


allowed_roles_association = db.Table('notification_allowed_roles',
                                     Column('notification_subscription_id', Integer,
                                            db.ForeignKey('notification_subscription.id'), nullable=False),
                                     Column('allowed_role_id', Integer, db.ForeignKey('faraday_role.id'),
                                            nullable=False)
                                     )


class NotificationSubscription(Metadata):
    __tablename__ = 'notification_subscription'
    id = Column(Integer, primary_key=True)
    event_type_id = Column(Integer, ForeignKey('event_type.id'), index=True, nullable=False)
    event_type = relationship(
        'EventType',
        backref=backref('event_type', cascade="all, delete-orphan")
    )
    allowed_roles = relationship("Role", secondary=allowed_roles_association)


class NotificationSubscriptionConfigBase(db.Model):
    __tablename__ = 'notification_subscription_config_base'
    id = Column(Integer, primary_key=True)
    subscription_id = Column(Integer, ForeignKey('notification_subscription.id'), index=True, nullable=False)
    subscription = relationship(
        'NotificationSubscription',
        backref=backref('notification_subscription_config', cascade="all, delete-orphan")
    )

    role_level = Column(Boolean, default=False)
    workspace_level = Column(Boolean, default=False)

    active = Column(Boolean, default=True)
    type = Column(String(24))

    __mapper_args__ = {
        'polymorphic_on': type,
        'polymorphic_identity': 'base'
    }

    __table_args__ = (
        UniqueConstraint('subscription_id', 'type', name='uix_subscriptionid_type'),
    )

    @property
    def dst(self):
        raise NotImplementedError('Notification subscription base dst called. Must Be implemented.')


class NotificationSubscriptionMailConfig(NotificationSubscriptionConfigBase):
    __tablename__ = 'notification_subscription_mail_config'
    id = Column(Integer, ForeignKey('notification_subscription_config_base.id'), primary_key=True)
    email = Column(String(50), nullable=True)
    user_notified_id = Column(Integer, ForeignKey('faraday_user.id'), index=True, nullable=True)
    user_notified = relationship(
        'User',
        backref=backref('notification_subscription_mail_config', cascade="all, delete-orphan")
    )

    __mapper_args__ = {
        'polymorphic_identity': NOTIFICATION_METHODS[0]
    }


class NotificationSubscriptionWebHookConfig(NotificationSubscriptionConfigBase):
    __tablename__ = 'notification_subscription_webhook_config'
    id = Column(Integer, ForeignKey('notification_subscription_config_base.id'), primary_key=True)
    url = Column(String(50), nullable=False)
    __mapper_args__ = {
        'polymorphic_identity': NOTIFICATION_METHODS[1]
    }


class NotificationSubscriptionWebSocketConfig(NotificationSubscriptionConfigBase):
    __tablename__ = 'notification_subscription_websocket_config'
    id = Column(Integer, ForeignKey('notification_subscription_config_base.id'), primary_key=True)
    user_notified_id = Column(Integer, ForeignKey('faraday_user.id'), index=True, nullable=True)
    user_notified = relationship(
        'User',
        backref=backref('notification_subscription_websocket_config', cascade="all, delete-orphan")
    )
    __mapper_args__ = {
        'polymorphic_identity': NOTIFICATION_METHODS[2]
    }


class NotificationEvent(db.Model):
    __tablename__ = 'notification_event'
    id = Column(Integer, primary_key=True)
    event_type_id = Column(Integer, ForeignKey('event_type.id'), index=True, nullable=False)
    event_type = relationship(
        'EventType',
        backref=backref('notification_event_type', cascade="all, delete-orphan")
    )
    object_id = Column(Integer, nullable=False)
    object_type_id = Column(Integer, ForeignKey('object_type.id'), index=True, nullable=False)
    object_type = relationship(
        'ObjectType',
        backref=backref('notification_event_object_type', cascade="all, delete-orphan")
    )

    notification_data = Column(JSONType, nullable=False)
    create_date = Column(DateTime, default=datetime.utcnow)

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="CASCADE"), index=True, nullable=True)
    workspace = relationship(
        'Workspace',
        backref=backref('notification_event_workspace', cascade="all, delete-orphan"),
    )

    @property
    def parent(self):
        return


class NotificationBase(db.Model):
    __tablename__ = 'notification_base'
    id = Column(Integer, primary_key=True)
    notification_event_id = Column(Integer, ForeignKey('notification_event.id', ondelete="CASCADE"), index=True, nullable=False)
    notification_event = relationship(
        'NotificationEvent',
        backref=backref('notifications', cascade="all, delete-orphan"),
    )
    notification_subscription_config_id = Column(Integer, ForeignKey('notification_subscription_config_base.id'),
                                                 index=True, nullable=False)
    notification_subscription_config = relationship(
        'NotificationSubscriptionConfigBase',
        backref=backref('notifications', cascade="all, delete-orphan"),
    )

    type = Column(String(24))

    __mapper_args__ = {
        'polymorphic_on': type,
        'polymorphic_identity': 'base'
    }


# TBI
class MailNotification(NotificationBase):
    __tablename__ = 'mail_notification'

    id = Column(Integer, ForeignKey('notification_base.id'), primary_key=True)

    __mapper_args__ = {
        'polymorphic_identity': NOTIFICATION_METHODS[0]
    }


# TBI
class WebHookNotification(NotificationBase):
    __tablename__ = 'webhook_notification'

    id = Column(Integer, ForeignKey('notification_base.id'), primary_key=True)

    __mapper_args__ = {
        'polymorphic_identity': NOTIFICATION_METHODS[1]
    }


class WebsocketNotification(NotificationBase):
    __tablename__ = 'websocket_notification'

    id = Column(Integer, ForeignKey('notification_base.id', ondelete='CASCADE'), primary_key=True)
    user_notified_id = Column(Integer, ForeignKey('faraday_user.id'), index=True)
    user_notified = relationship(
        'User',
        backref=backref('notifications', cascade="all, delete-orphan")
    )

    mark_read = Column(Boolean, default=False, index=True)

    __mapper_args__ = {
        'polymorphic_identity': NOTIFICATION_METHODS[2]
    }


class Notification(db.Model):
    __tablename__ = 'notification'
    id = Column(Integer, primary_key=True)
    user_notified_id = Column(Integer, ForeignKey('faraday_user.id'), index=True, nullable=False)
    user_notified = relationship(
        'User',
        backref=backref('notification', cascade="all, delete-orphan"),
        # primaryjoin="User.id == Notification.user_notified_id"
    )

    object_id = Column(Integer, nullable=False)
    object_type = Column(Enum(*OBJECT_TYPES, name='object_types'), nullable=False)
    notification_text = Column(Text, nullable=False)

    workspace_id = Column(Integer, ForeignKey('workspace.id'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        backref=backref('notification', cascade="all, delete-orphan"),
        # primaryjoin="Notification.id == Notification.workspace_id"
    )

    mark_read = Column(Boolean, default=False, index=True)
    create_date = Column(DateTime, default=datetime.utcnow)

    @property
    def parent(self):
        return


def rule_default_name(context):
    model = context.get_current_parameters()['model']
    create_date = context.get_current_parameters()['create_date']
    return f'Job for model {model} @ {create_date.isoformat()}'


association_pipelines_and_jobs_table = Table(
    'association_pipelines_and_jobs_table',
    db.Model.metadata,
    Column('pipeline_id', Integer, ForeignKey('pipeline.id')),
    Column('workflow_id', Integer, ForeignKey('workflow.id'))
)


class Pipeline(Metadata):
    __tablename__ = "pipeline"
    id = Column(Integer, primary_key=True)
    name = Column(String, default=f"Pipeline-{datetime.now()}", unique=True, nullable=False)
    description = Column(String, default="", nullable=False)
    jobs_order = Column(String, default="")
    jobs = relationship(
        'Workflow',
        secondary=association_pipelines_and_jobs_table,
        back_populates="pipelines"
    )
    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete="SET NULL"), index=True, nullable=True)
    workspace = relationship('Workspace', backref=backref('pipelines'))

    enabled = Column(Boolean, nullable=False, default=False)
    running = Column(Boolean, nullable=False, default=False)
    running_since = Column(DateTime, nullable=True)

    @property
    def parent(self):
        return


class Workflow(Metadata):
    VALID_MODELS = ("vulnerability", "vulnerability_web", "host", "service")

    __tablename__ = 'workflow'
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False, unique=True, default=rule_default_name)
    description = Column(String, nullable=False, default='')
    model = Column(Enum(*VALID_MODELS, name='valid_workflow_models'), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)

    pipelines = relationship(
        'Pipeline',
        secondary=association_pipelines_and_jobs_table,
        back_populates="jobs"
    )
    conditions = relationship('Condition', back_populates='workflow', cascade="all, delete-orphan")
    actions = relationship('Action', back_populates='workflow', cascade="all, delete-orphan")
    executions = relationship('WorkflowExecution', back_populates='workflow', cascade="all, delete-orphan")

    @property
    def parent(self):
        return

    @property
    def root_condition(self):
        for condition in self.conditions:
            if condition.is_root:
                return condition
        return None


class Condition(Metadata):
    TYPES = ['and', 'or', 'xor', 'leaf']

    __tablename__ = 'condition'
    id = Column(Integer, primary_key=True)
    parent_id = Column(Integer, ForeignKey('condition.id'))
    parent = relationship("Condition", remote_side=[id])
    children = relationship("Condition", lazy="joined", join_depth=2)
    type = Column(Enum(*TYPES, name='condition_types'))
    field = Column(String(50), nullable=True)
    operator = Column(String(50), nullable=True)
    data = Column(Text, nullable=True)
    is_root = Column(Boolean, nullable=False, default=False)

    workflow_id = Column(Integer, ForeignKey('workflow.id'), index=True, nullable=False)
    workflow = relationship('Workflow', back_populates="conditions")


class Action(Metadata):
    __tablename__ = 'action'
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=True)
    description = Column(String, nullable=False, default='')
    command = Column(String, nullable=False)
    field = Column(String, nullable=True)
    value = Column(String, nullable=True)
    custom_field = Column(Boolean, default=False)
    target = Column(String, nullable=True, default='')

    workflow_id = Column(Integer, ForeignKey('workflow.id'), index=True, nullable=True)
    workflow = relationship('Workflow', back_populates="actions")


class WorkflowExecution(Metadata):
    __tablename__ = 'workflow_execution'
    id = Column(Integer, primary_key=True)
    successful = Column(Boolean, nullable=False)
    message = Column(String, nullable=False)
    workflow_id = Column(Integer, ForeignKey('workflow.id'), index=True, nullable=False)
    workflow = relationship('Workflow', back_populates='executions')
    object_and_id = Column(String, nullable=False)


class Executor(Metadata):
    __tablename__ = 'executor'
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    agent_id = Column(Integer, ForeignKey('agent.id', ondelete='CASCADE'), index=True, nullable=False)
    agent = relationship(
        'Agent',
        backref=backref('executors', cascade="all, delete-orphan"),
    )
    parameters_metadata = Column(JSONType, nullable=False, default={})
    parameters_data = Column(JSONType, nullable=False, default={})
    last_run = Column(DateTime)
    category = Column(JSONType, nullable=True)
    tool = Column(String(50), nullable=True)
    website = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, server_default=text('true'))
    # Names only: the agent never sends varenv values back
    varenvs_set = Column(JSONType, nullable=False, default=list, server_default=text("'[]'"))
    # workspace_id = Column(Integer, ForeignKey('workspace.id'), index=True, nullable=False)
    # workspace = relationship('Workspace', backref=backref('executors', cascade="all, delete-orphan"))

    __table_args__ = (
        UniqueConstraint('name', 'agent_id', name='uix_executor_table_agent_id_name'),
    )


agents_schedule_workspace_table = Table(
    "agents_schedule_workspace_table",
    db.Model.metadata,
    Column("workspace_id", Integer, ForeignKey("workspace.id", ondelete="CASCADE")),
    Column("agents_schedule_id", Integer, ForeignKey("agent_schedule.id")),
)


class SchedulerGeneric(Metadata):

    SCHEDULER_TYPES = ['cloud_agent', 'agent']
    SEVERITIES = ['UNCLASSIFIED', 'INFO', 'LOW', 'MED', 'HIGH', 'CRITICAL']

    __tablename__ = 'agent_schedule'
    id = Column(Integer, primary_key=True)
    description = NonBlankColumn(Text, nullable=False)
    # Only used by 'cron' schedules
    crontab = Column(Text, nullable=True, info={'allow_blank': False})
    timezone = NonBlankColumn(Text, nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    last_run = Column(DateTime)
    schedule_type = Column(Enum(*SCHEDULE_TYPES, name='schedule_frequency_types'), nullable=False,
                           default=SCHEDULE_TYPE_CRON, server_default=SCHEDULE_TYPE_CRON)
    # Naive UTC. 'cron' never fires before start_date; 'once' fires at run_at.
    start_date = Column(DateTime, nullable=True)
    run_at = Column(DateTime, nullable=True)
    ignore_info = Column(Boolean, default=False)
    resolve_hostname = Column(Boolean, default=True)
    vuln_tag = Column(String, default="")
    service_tag = Column(String, default="")
    host_tag = Column(String, default="")
    parameters = Column(JSONType, nullable=False, default={})
    type = Column(Enum(*SCHEDULER_TYPES, name='scheduler_types'), nullable=False)
    min_severity = Column(Enum(*SEVERITIES, name='scheduler_severities'), nullable=True)
    max_severity = Column(Enum(*SEVERITIES, name='scheduler_severities'), nullable=True)

    workspaces = relationship(
        'Workspace',
        secondary=agents_schedule_workspace_table,
        backref='agent_scheduler',
    )

    @declared_attr
    def executor_id(self):
        return Column(Integer, db.ForeignKey('executor.id'), index=True)

    @declared_attr
    def cloud_agent_id(self):
        return Column(Integer, db.ForeignKey('cloud_agent.id'), index=True)

    @property
    def next_run(self):
        # Same fallback as the crontab thread, so this matches when it actually fires
        tz = dateutil.tz.gettz(self.timezone) or dateutil.tz.tzlocal()
        now = datetime.now(tz=tz)
        if self.schedule_type == SCHEDULE_TYPE_ONCE:
            run_at = to_aware(self.run_at, tz)
            # Past run_at it's still pending during the grace period (e.g. the agent was offline)
            if not self.active or run_at is None or now - run_at > ONCE_GRACE_PERIOD:
                return None
            return run_at
        try:
            return next_cron_run(self.crontab, tz, now, start_date=self.start_date)
        except (CroniterError, ValueError, TypeError):
            # An unparseable crontab must not break serialization of the list
            return None

    __mapper_args__ = {
        'polymorphic_on': type
    }


class AgentsSchedule(SchedulerGeneric):
    __tablename__ = None

    executor = relationship(
        'Executor',
        backref=backref('schedules', cascade="all, delete-orphan"),
    )

    @declared_attr
    def executor_id(self):
        return SchedulerGeneric.__table__.c.get('executor_id',
                                                Column(Integer,
                                                       db.ForeignKey('executor.id'),
                                                       nullable=False,
                                                       index=True))

    @property
    def parent(self):
        return self.executor.agent

    __mapper_args__ = {
        'polymorphic_identity': SchedulerGeneric.SCHEDULER_TYPES[1]
    }


class CloudAgentsSchedule(SchedulerGeneric):
    __tablename__ = None
    cloud_agent = relationship(
        'CloudAgent',
        backref=backref('schedules', cascade="all, delete-orphan"),
    )

    @property
    def parent(self):
        return self.cloud_agent

    @declared_attr
    def cloud_agent_id(self):
        return SchedulerGeneric.__table__.c.get('cloud_agent_id',
                                                Column(Integer,
                                                       db.ForeignKey('cloud_agent.id'),
                                                       nullable=False,
                                                       index=True))

    __mapper_args__ = {
        'polymorphic_identity': SchedulerGeneric.SCHEDULER_TYPES[0]
    }


def generate_agent_token():
    return "".join([SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(64)])


def generate_dispatcher_id():
    return secrets.token_urlsafe(16)


class Agent(Metadata):
    __tablename__ = 'agent'
    id = Column(Integer, primary_key=True)
    token = Column(Text, unique=True, nullable=False, default=lambda: generate_agent_token())

    name = NonBlankColumn(Text)
    description = BlankColumn(Text)
    active = Column(Boolean, default=True)
    sid = Column(Text)  # socketio sid
    # Pairs the dispatcher that registers with an agent created in advance from the UI. It is cleared when the
    # agent is claimed, so an agent that still has it is waiting for its dispatcher.
    dispatcher_id = Column(String(22), nullable=True, unique=True)
    # Features announced by the agent on join_agent, e.g. "remote_config"
    features = Column(JSONType, nullable=False, default=list, server_default=text("'[]'"))
    # [{"repo_name": ..., "available": ...}] for every tool the agent knows, announced on connection
    capabilities = Column(JSONType, nullable=False, default=list, server_default=text("'[]'"))

    @property
    def parent(self):
        return

    @property
    def pending_registration(self):
        return self.dispatcher_id is not None

    @property
    def remote_config(self):
        return 'remote_config' in self.features

    @property
    def remote_config_read(self):
        return 'remote_config_read' in self.features

    @property
    def is_online(self):
        return self.sid is not None

    @property
    def is_offline(self):
        return self.sid is None

    @property
    def status(self):
        if self.is_online:
            return 'online'
        else:
            return 'offline'

    @property
    def last_run(self):
        # Through the relationship, which the agents views eager load, instead of a query per agent
        return max((executor.last_run for executor in self.executors if executor.last_run is not None),
                   default=None)

    def __repr__(self):
        return f"Agent {self.name}"


class AgentExecution(Metadata):
    __tablename__ = 'agent_execution'
    id = Column(Integer, primary_key=True)
    running = Column(Boolean, nullable=True)
    successful = Column(Boolean, nullable=True)
    message = Column(String, nullable=True)
    # Naive UTC. Set when the run is over (finished, failed or the agent disconnected)
    end_date = Column(DateTime, nullable=True)
    executor_id = Column(Integer, ForeignKey('executor.id', ondelete='CASCADE'), index=True, nullable=False)
    executor = relationship('Executor', foreign_keys=[executor_id],
                            backref=backref('executions', cascade="all, delete-orphan"))

    workspace_id = Column(Integer, ForeignKey('workspace.id'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        backref=backref('agent_executions', cascade="all, delete-orphan")
    )
    parameters_data = Column(JSONType, nullable=False)
    command_id = Column(Integer, ForeignKey('command.id', ondelete='SET NULL'), index=True)
    command = relationship(
        'Command',
        foreign_keys=[command_id],
        backref=backref('agent_execution_id', cascade="all, delete-orphan")
    )
    triggered_by = Column(String, nullable=True)
    run_uuid = Column(UUID(as_uuid=True), nullable=True, index=True)

    @property
    def parent(self):
        return

    def notification_message(self, _event, user=None):
        if self.command.end_date:
            return f"{self.executor.agent.name} finished"
        elif self.running:
            return f"{self.executor.agent.name} running"


class CloudAgent(Metadata):
    __tablename__ = "cloud_agent"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    slug = Column(String, nullable=False, unique=True)
    access_token = Column(Text, unique=True)
    params = Column(JSONType)
    parameters_data = Column(JSONType, nullable=False, default={})
    category = Column(JSONType, nullable=True)
    description = BlankColumn(Text)
    tools_count = Column(Integer, nullable=False, default=1)
    website = Column(Text, nullable=True)
    # A blocked (inactive) cloud agent can't be run, neither manually nor by its schedules
    active = Column(Boolean, nullable=False, default=True, server_default=text('true'))

    @property
    def parent(self):
        return


class CloudAgentExecution(Metadata):
    __tablename__ = 'cloud_agent_execution'
    id = Column(Integer, primary_key=True)
    running = Column(Boolean, nullable=True)
    successful = Column(Boolean, nullable=True)
    message = Column(String, nullable=True)
    # Naive UTC. Set when the run is over (finished or failed)
    end_date = Column(DateTime, nullable=True)

    cloud_agent_id = Column(Integer, ForeignKey('cloud_agent.id', ondelete='CASCADE'), index=True, nullable=False)
    cloud_agent = relationship(
        'CloudAgent',
        backref=backref('cloud_agent_executions', cascade="all, delete-orphan"),
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        backref=backref('cloud_agent_executions', cascade="all, delete-orphan")
    )
    parameters_data = Column(JSONType, nullable=False)
    command_id = Column(Integer, ForeignKey('command.id', ondelete='SET NULL'), index=True)
    command = relationship(
        'Command',
        foreign_keys=[command_id],
        backref=backref('cloud_agent_execution_id', cascade="all, delete-orphan")
    )
    last_run = Column(DateTime)
    triggered_by = Column(String, nullable=True)
    run_uuid = Column(UUID(as_uuid=True), nullable=True, index=True)
    tasks_completed = Column(Integer, nullable=False, default=0)
    # The run's stages as the Cloud Agent Manager last reported them, whole
    # (name, status, times...); null for a run that never reported any.
    # stages_version is that report's own version, so an older one that
    # arrives late doesn't replace a newer one.
    stages = Column(JSONType, nullable=True)
    stages_version = Column(Integer, nullable=False, default=0)

    @property
    def parent(self):
        return


class SearchFilter(Metadata):
    __tablename__ = 'search_filter'
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    json_query = Column(String, nullable=False)  # meant to store json but just readonly
    user_query = Column(String, nullable=False)


class Configuration(Metadata):
    __tablename__ = "configuration"
    id = Column(Integer, primary_key=True)
    key = Column(String, unique=True, nullable=False)
    value = Column(JSONType, nullable=False)


class AnalyticsConfig:
    VULNS_PER_HOST = 'vulnerabilities_per_host'
    VULNS_PER_STATUS = 'vulnerabilities_per_status'
    VULNS_PER_SEVERITY = 'vulnerabilities_per_severity'
    TOP_TEN_MOST_AFFECTED_HOSTS = 'top_ten_most_affected_hosts'
    TOP_TEN_MOST_REPEATED_VULNS = 'top_ten_most_repeated_vulns'
    MONTHLY_EVOLUTION_BY_STATUS = 'monthly_evolution_by_status'
    MONTHLY_EVOLUTION_BY_SEVERITY = 'monthly_evolution_by_severity'
    VULNERABILITIES_BY_RISK_SCORE = 'vulnerabilities_by_risk_score'

    TYPES = [
        VULNS_PER_HOST,
        VULNS_PER_STATUS,
        VULNS_PER_SEVERITY,
        TOP_TEN_MOST_AFFECTED_HOSTS,
        TOP_TEN_MOST_REPEATED_VULNS,
        MONTHLY_EVOLUTION_BY_STATUS,
        MONTHLY_EVOLUTION_BY_SEVERITY,
        VULNERABILITIES_BY_RISK_SCORE
    ]


class Analytics(Metadata):
    __tablename__ = "analytics"

    id = Column(Integer, primary_key=True)
    name = Column(Text, nullable=False, unique=True)
    description = Column(Text, nullable=True)
    type = Column(Enum(*AnalyticsConfig.TYPES, name='analytics_types'), nullable=False)
    filters = Column(JSONType, nullable=False)
    data = Column(JSONType, nullable=False)
    show_data_table = Column(Boolean, default=False)


class BaseNotification(Metadata):
    __tablename__ = "base_notification"

    id = Column(Integer, primary_key=True)
    data = Column(JSONType, nullable=False)
    processed = Column(Boolean, default=False)
    verbose = Column(Boolean, default=False)

    def __repr__(self):
        return f"Notification ID:{self.id}, type:{self.data.get('type')}, subtype:{self.data.get('subtype')}"


class UserNotification(Metadata):
    __tablename__ = "user_notification"

    id = Column(Integer, primary_key=True)
    message = Column(Text, nullable=False)
    extra_data = Column(JSONType, nullable=True)
    type = Column(String, nullable=False)
    subtype = Column(String, nullable=False)
    read = Column(Boolean, default=False)
    triggered_by = Column(JSONType)
    user_id = Column(Integer, ForeignKey('faraday_user.id'), index=True, nullable=False)
    user = relationship('User',
                        backref=backref('user_notifications', cascade="all, delete-orphan"),
                        foreign_keys=[user_id])
    links_to = Column(JSONType, nullable=True)
    event_date = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index(
            'ix_user_notification_user_id_unread',
            'user_id',
            postgresql_where=text('read = false'),
        ),
        Index('ix_user_notification_user_id_id', 'user_id', 'id'),
    )

    def mark_as_read(self):
        self.read = True

    def __repr__(self):
        return f"{self.message}"


class UserNotificationSettings(Metadata):
    __tablename__ = 'user_notification_settings'
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('faraday_user.id'))
    user = relationship('User',
                        backref=backref('notification_settings', uselist=False, cascade="all, delete-orphan"),
                        foreign_keys=[user_id])

    paused = Column(Boolean, default=False)
    slack_id = Column(String, nullable=True, default=None)
    no_self_notify = Column(Boolean, default=False)

    agents_enabled = Column(Boolean, default=True)
    agents_app = Column(Boolean, default=True)
    agents_email = Column(Boolean, default=False)
    agents_slack = Column(Boolean, default=False)

    analytics_enabled = Column(Boolean, default=True)
    analytics_app = Column(Boolean, default=True)
    analytics_email = Column(Boolean, default=False)
    analytics_slack = Column(Boolean, default=False)

    cli_enabled = Column(Boolean, default=True)
    cli_app = Column(Boolean, default=True)
    cli_email = Column(Boolean, default=False)
    cli_slack = Column(Boolean, default=False)

    comments_enabled = Column(Boolean, default=True)
    comments_app = Column(Boolean, default=True)
    comments_email = Column(Boolean, default=False)
    comments_slack = Column(Boolean, default=False)

    hosts_enabled = Column(Boolean, default=True)
    hosts_app = Column(Boolean, default=True)
    hosts_email = Column(Boolean, default=False)
    hosts_slack = Column(Boolean, default=False)

    users_enabled = Column(Boolean, default=True)
    users_app = Column(Boolean, default=True)
    users_email = Column(Boolean, default=False)
    users_slack = Column(Boolean, default=False)

    reports_enabled = Column(Boolean, default=True)
    reports_app = Column(Boolean, default=True)
    reports_email = Column(Boolean, default=False)
    reports_slack = Column(Boolean, default=False)

    ws_sum_reports_enabled = Column(Boolean, default=True)
    ws_sum_reports_app = Column(Boolean, default=True)
    ws_sum_reports_email = Column(Boolean, default=False)
    ws_sum_reports_slack = Column(Boolean, default=False)

    vulnerabilities_enabled = Column(Boolean, default=True)
    vulnerabilities_app = Column(Boolean, default=True)
    vulnerabilities_email = Column(Boolean, default=False)
    vulnerabilities_slack = Column(Boolean, default=False)

    workspaces_enabled = Column(Boolean, default=True)
    workspaces_app = Column(Boolean, default=True)
    workspaces_email = Column(Boolean, default=False)
    workspaces_slack = Column(Boolean, default=False)

    pipelines_enabled = Column(Boolean, default=True)
    pipelines_app = Column(Boolean, default=True)
    pipelines_email = Column(Boolean, default=False)
    pipelines_slack = Column(Boolean, default=False)

    executive_reports_enabled = Column(Boolean, default=True)
    executive_reports_app = Column(Boolean, default=True)
    executive_reports_email = Column(Boolean, default=False)
    executive_reports_slack = Column(Boolean, default=False)

    planner_enabled = Column(Boolean, default=True)
    planner_app = Column(Boolean, default=True)
    planner_email = Column(Boolean, default=False)
    planner_slack = Column(Boolean, default=False)

    integrations_enabled = Column(Boolean, default=True)
    integrations_app = Column(Boolean, default=True)
    integrations_email = Column(Boolean, default=False)
    integrations_slack = Column(Boolean, default=False)

    other_enabled = Column(Boolean, default=True)
    other_app = Column(Boolean, default=True)
    other_email = Column(Boolean, default=False)
    other_slack = Column(Boolean, default=False)

    adv_high_crit_vuln_enabled = Column(Boolean, default=False)
    adv_high_crit_vuln_app = Column(Boolean, default=False)
    adv_high_crit_vuln_email = Column(Boolean, default=False)
    adv_high_crit_vuln_slack = Column(Boolean, default=False)
    adv_high_crit_vuln = Column(Boolean, default=False)

    adv_risk_score_threshold_enabled = Column(Boolean, default=False)
    adv_risk_score_threshold_app = Column(Boolean, default=False)
    adv_risk_score_threshold_email = Column(Boolean, default=False)
    adv_risk_score_threshold_slack = Column(Boolean, default=False)
    adv_risk_score_threshold = Column(Integer, default=0)

    adv_vuln_open_days_critical_enabled = Column(Boolean, default=False)
    adv_vuln_open_days_critical_app = Column(Boolean, default=False)
    adv_vuln_open_days_critical_email = Column(Boolean, default=False)
    adv_vuln_open_days_critical_slack = Column(Boolean, default=False)
    adv_vuln_open_days_critical = Column(Integer, default=0)

    adv_vuln_open_days_high_enabled = Column(Boolean, default=False)
    adv_vuln_open_days_high_app = Column(Boolean, default=False)
    adv_vuln_open_days_high_email = Column(Boolean, default=False)
    adv_vuln_open_days_high_slack = Column(Boolean, default=False)
    adv_vuln_open_days_high = Column(Integer, default=0)

    adv_vuln_open_days_medium_enabled = Column(Boolean, default=False)
    adv_vuln_open_days_medium_app = Column(Boolean, default=False)
    adv_vuln_open_days_medium_email = Column(Boolean, default=False)
    adv_vuln_open_days_medium_slack = Column(Boolean, default=False)
    adv_vuln_open_days_medium = Column(Integer, default=0)

    adv_vuln_open_days_low_enabled = Column(Boolean, default=False)
    adv_vuln_open_days_low_app = Column(Boolean, default=False)
    adv_vuln_open_days_low_email = Column(Boolean, default=False)
    adv_vuln_open_days_low_slack = Column(Boolean, default=False)
    adv_vuln_open_days_low = Column(Integer, default=0)


class EmailNotification(db.Model):
    id = Column(Integer, primary_key=True)
    user_email = Column(String, nullable=False)
    message = Column(String, nullable=False)
    processed = Column(Boolean, default=False)


class SlackNotification(db.Model):
    id = Column(Integer, primary_key=True)
    slack_id = Column(String, nullable=False)
    message = Column(String, nullable=False)
    processed = Column(Boolean, default=False)


class VulnerabilityStatusHistory(db.Model):

    FIELD_STATUS = 'status'
    FIELD_CONFIRMED = 'confirmed'
    FIELD_FALSE_POSITIVE = 'false_positive'
    FIELDS = [FIELD_STATUS, FIELD_CONFIRMED, FIELD_FALSE_POSITIVE]

    __tablename__ = 'vulnerability_status_history'
    id = Column(Integer, primary_key=True)
    # Which field changed. Status rows carry `status`; confirmed/false_positive rows carry `value`.
    field = Column(Enum(*FIELDS, name='vulnerability_status_history_fields'), nullable=False,
                   default=FIELD_STATUS, server_default=FIELD_STATUS)
    status = Column(Enum(*VulnerabilityGeneric.STATUSES, name='vulnerability_status_history_statuses'), nullable=True)
    value = Column(Boolean, nullable=True)
    change_date = Column(DateTime, default=datetime.utcnow)
    vulnerability_id = Column(Integer, ForeignKey('vulnerability.id', ondelete='CASCADE'), nullable=False)

    user_id = Column(Integer, ForeignKey('faraday_user.id', ondelete="SET NULL"), nullable=True)
    user = relationship(
        'User',
        foreign_keys=[user_id]
    )

    __table_args__ = (
        Index('ix_vulnerability_status_history_vulnerability_id', vulnerability_id),
        Index('ix_vulnerability_status_history_change_date', change_date),
        Index('ix_user_id_vulnerability_status_history', user_id),
        Index('ix_vulnerability_status_history_vuln_status', vulnerability_id, status),
    )


class PermissionsGroup(db.Model):
    __tablename__ = 'permissions_group'

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False, unique=True)


class PermissionsUnit(db.Model):
    __tablename__ = 'permissions_unit'

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False, unique=True)
    permissions_group_id = Column(Integer, ForeignKey('permissions_group.id'), index=True, nullable=False)
    permissions_group = relationship(
        'PermissionsGroup',
        backref=backref('permissions_units', cascade="all, delete-orphan"),
        foreign_keys=[permissions_group_id],
    )


class PermissionsUnitAction(db.Model):
    __tablename__ = 'permissions_unit_action'
    CREATE_ACTION = 'create'
    READ_ACTION = 'read'
    UPDATE_ACTION = 'update'
    DELETE_ACTION = 'delete'
    RUN_ACTION = 'run'
    TAG_ACTION = 'tag'
    ACTIONS = [CREATE_ACTION, READ_ACTION, UPDATE_ACTION, DELETE_ACTION, RUN_ACTION, TAG_ACTION]

    id = Column(Integer, primary_key=True)

    permissions_unit_id = Column(Integer, ForeignKey('permissions_unit.id'), index=True, nullable=False)
    permissions_unit = relationship(
        'PermissionsUnit',
        backref=backref('permissions_actions', cascade="all, delete-orphan"),
        foreign_keys=[permissions_unit_id],
    )
    action_type = Column(Enum(*ACTIONS, name='action_types'), nullable=False, default=READ_ACTION)

    __table_args__ = (UniqueConstraint(permissions_unit_id, action_type, name='uix_permissions_unit_action'),)


class RolePermission(db.Model):
    __tablename__ = 'role_permission'

    id = Column(Integer, primary_key=True)

    unit_action_id = Column(Integer, ForeignKey('permissions_unit_action.id'), index=True, nullable=False)
    unit_action = relationship(
        'PermissionsUnitAction',
        backref=backref('role_permissions', cascade="all, delete-orphan"),
        foreign_keys=[unit_action_id],
    )
    role_id = Column(Integer, ForeignKey('faraday_role.id'), index=True, nullable=False)
    role = relationship(
        'Role',
        backref=backref('unit_action_permissions', cascade="all, delete-orphan"),
        foreign_keys=[role_id],
    )

    allowed = Column(Boolean, default=False, nullable=False)

    __table_args__ = (UniqueConstraint(unit_action_id, role_id, name='uix_unit_action_role'),)


class WorkspaceSummaryReport(Metadata):
    DAILY_TYPE = 'daily'
    WEEKLY_TYPE = 'weekly'
    BIWEEKLY_TYPE = 'biweekly'
    MONTHLY_TYPE = 'monthly'
    YEARLY_TYPE = 'yearly'

    # daily/yearly are kept in the DB enum for backwards compatibility (no
    # rows ever used them) but are not offered by the Report Subscriptions
    # feature; the API schema restricts input to weekly/biweekly/monthly.
    SUMMARY_PERIOD_TYPES = [
        DAILY_TYPE,
        WEEKLY_TYPE,
        BIWEEKLY_TYPE,
        MONTHLY_TYPE,
        YEARLY_TYPE,
    ]

    # Cadences actually offered by Report Subscriptions (subset of the
    # legacy SUMMARY_PERIOD_TYPES DB enum).
    SUBSCRIPTION_PERIOD_TYPES = [WEEKLY_TYPE, BIWEEKLY_TYPE, MONTHLY_TYPE]

    CUSTOM_PRESET = 'custom'

    # Valid `schedule_day` values for weekly/biweekly: always a weekday
    # (send on the first occurrence of that weekday).
    MONDAY = 'monday'
    TUESDAY = 'tuesday'
    WEDNESDAY = 'wednesday'
    THURSDAY = 'thursday'
    FRIDAY = 'friday'
    SATURDAY = 'saturday'
    SUNDAY = 'sunday'
    WEEKDAYS = [MONDAY, TUESDAY, WEDNESDAY, THURSDAY, FRIDAY, SATURDAY, SUNDAY]

    FIRST_DAY_OF_MONTH = 'first_day_of_month'
    LAST_DAY_OF_MONTH = 'last_day_of_month'
    # Monthly only offers 3 options: first Monday of the month, or the two
    # calendar-day sentinels - not every weekday like weekly/biweekly does.
    MONTHLY_SCHEDULE_DAYS = [MONDAY, FIRST_DAY_OF_MONTH, LAST_DAY_OF_MONTH]

    __tablename__ = 'workspace_summary_report'
    id = Column(Integer, primary_key=True)

    user_id = Column(Integer, ForeignKey('faraday_user.id', ondelete='CASCADE'), index=True, nullable=False)
    user = relationship(
        'User',
        backref=backref('workspace_summary_reports', cascade="all, delete-orphan", passive_deletes=True),
        foreign_keys=[user_id],
    )

    workspace_id = Column(Integer, ForeignKey('workspace.id', ondelete='CASCADE'), index=True, nullable=False)
    workspace = relationship(
        'Workspace',
        foreign_keys=[workspace_id],
        backref=backref('workspace_summary_reports', cascade="all, delete-orphan", passive_deletes=True),
    )

    recipients = Column(JSONType, nullable=False, default={})
    summary_period_type = Column(
        Enum(*SUMMARY_PERIOD_TYPES, name='summary_period_types'),
        nullable=False,
        default='weekly',
    )
    active = Column(Boolean, nullable=False, default=True)

    # Day of week ('monday'..'sunday') for weekly/biweekly, or day of month
    # for monthly. Kept as a free-form string since the exact set of
    # monthly options (wireframe 02B) isn't validated at the DB layer.
    schedule_day = Column(String, nullable=True)
    schedule_time = Column(Time, nullable=True)

    # Next scheduled run, kept up to date by the scheduler (see
    # faraday/ws_sum_reports/ws_sum_reports.py); drives the "Next delivery"
    # column in the UI.
    next_delivery = Column(DateTime, nullable=True, index=True)

    # CUSTOM_PRESET or a preset key (see faraday/ws_sum_reports/sections.py).
    content_preset = Column(String, nullable=False, default=CUSTOM_PRESET)
    # Section keys selected when content_preset == CUSTOM_PRESET.
    content_sections = Column(JSONType, nullable=False, default=[])

    # Delivery methods, combinable and independent.
    send_by_email = Column(Boolean, nullable=False, default=True)
    save_in_faraday = Column(Boolean, nullable=False, default=True)

    __table_args__ = (
        UniqueConstraint(
            'workspace_id', 'user_id', 'summary_period_type',
            name='uix_workspace_summary_report_workspace_user_period',
        ),
    )


class WorkspaceSummaryReportRun(Metadata):
    __tablename__ = 'workspace_summary_report_run'
    id = Column(Integer, primary_key=True)

    workspace_summary_report_id = Column(
        Integer,
        ForeignKey('workspace_summary_report.id', ondelete='CASCADE'),
        index=True,
        nullable=False,
    )
    workspace_summary_report = relationship(
        'WorkspaceSummaryReport',
        foreign_keys=[workspace_summary_report_id],
        backref=backref('runs', cascade="all, delete-orphan", passive_deletes=True),
    )

    # Denormalized copy of the generated File's filename: set once at
    # creation and never updated afterwards, so listing runs doesn't need to
    # join the polymorphic File table.
    filename = NonBlankColumn(Text)

    @property
    def attachments(self):
        return db.session.query(File).filter_by(
            object_id=self.id,
            object_type='ws_sum_report',
        )


# Indexes to speed up queries
Index("idx_vulnerability_severity_hostid_serviceid",
      VulnerabilityGeneric.__table__.c.severity,
      VulnerabilityGeneric.__table__.c.host_id,
      VulnerabilityGeneric.__table__.c.service_id)

Index("ix_vulnerability_severity_serviceid",
      VulnerabilityGeneric.__table__.c.severity,
      VulnerabilityGeneric.__table__.c.service_id)

# This constraint uses Columns from different classes
# Since it applies to the table vulnerability it should be adVulnerability.ded to the Vulnerability class
# However, since it contains columns from children classes, this cannot be done
# This is a workaround suggested by SQLAlchemy's creator
CheckConstraint('((Vulnerability.host_id IS NOT NULL)::int+'
                '(Vulnerability.service_id IS NOT NULL)::int+'
                '(Vulnerability.source_code_id IS NOT NULL)::int)=1',
                name='check_vulnerability_host_service_source_code',
                table=VulnerabilityGeneric.__table__)

vulnerability_uniqueness = DDL(
    "CREATE UNIQUE INDEX uix_vulnerability ON %(fullname)s "
    "(md5(name), md5(description), type, COALESCE(host_id, -1), COALESCE(service_id, -1), "
    "COALESCE(md5(method), ''), COALESCE(md5(parameter_name), ''), COALESCE(md5(path), ''), "
    "COALESCE(md5(website), ''), workspace_id, COALESCE(source_code_id, -1));"
)

vulnerability_uniqueness_sqlite = DDL(
    "CREATE UNIQUE INDEX uix_vulnerability ON %(fullname)s "
    "(name, description, type, COALESCE(host_id, -1), COALESCE(service_id, -1), "
    "COALESCE(method, ''), COALESCE(parameter_name, ''), COALESCE(path, ''), "
    "COALESCE(website, ''), workspace_id, COALESCE(source_code_id, -1));"
)

event.listen(
    VulnerabilityGeneric.__table__,
    'after_create',
    vulnerability_uniqueness.execute_if(dialect='postgresql')
)

event.listen(
    VulnerabilityGeneric.__table__,
    'after_create',
    vulnerability_uniqueness_sqlite.execute_if(dialect='sqlite')
)

# Latest run among the cloud agent executions. Deferred: the views that dump it
# undefer it, so it comes in the same query instead of one query per cloud agent.
CloudAgent.last_run = column_property(
    select(func.max(CloudAgentExecution.last_run))
    .where(CloudAgentExecution.cloud_agent_id == CloudAgent.id)
    .correlate_except(CloudAgentExecution)
    .scalar_subquery(),
    deferred=True,
)

# Column properties on VulnerabilityGeneric that reference other tables via
# correlated subqueries are added here, after all classes are defined, so that
# SQLAlchemy can rewrite the parent-table references when the outer FROM is
# aliased (e.g. by eager-load subqueries).
VulnerabilityGeneric.creator_command_id = column_property(
    select(CommandObject.command_id)
    .where(CommandObject.object_type == 'vulnerability')
    .where(CommandObject.object_id == VulnerabilityGeneric.id)
    .where(CommandObject.workspace_id == VulnerabilityGeneric.workspace_id)
    # Commands linked in the same transaction share create_date: the id keeps the first one
    .order_by(asc(CommandObject.create_date), asc(CommandObject.id))
    .limit(1)
    .correlate(VulnerabilityGeneric)
    .scalar_subquery(),
    deferred=True,
)

VulnerabilityGeneric.creator_command_tool = column_property(
    select(Command.tool)
    .select_from(join(Command, CommandObject, Command.id == CommandObject.command_id))
    .where(CommandObject.object_type == 'vulnerability')
    .where(CommandObject.object_id == VulnerabilityGeneric.id)
    .where(CommandObject.workspace_id == VulnerabilityGeneric.workspace_id)
    .order_by(asc(CommandObject.create_date), asc(CommandObject.id))
    .limit(1)
    .correlate(VulnerabilityGeneric)
    .scalar_subquery(),
    deferred=True,
)

_host_ip_query = (
    select(Host.ip)
    .where(VulnerabilityGeneric.host_id == Host.id)
    .correlate(VulnerabilityGeneric)
    .scalar_subquery()
)
_service_inner_ip = aliased(Host, name='host_inner')
_service_ip_query = (
    select(_service_inner_ip.ip)
    .where(VulnerabilityGeneric.service_id == Service.id)
    .where(_service_inner_ip.id == Service.host_id)
    .correlate(VulnerabilityGeneric)
    .scalar_subquery()
)
VulnerabilityGeneric.target_host_ip = column_property(
    case(
        (VulnerabilityGeneric.host_id.isnot(None), _host_ip_query),
        (VulnerabilityGeneric.service_id.isnot(None), _service_ip_query),
    ),
    deferred=True,
)

_host_os_query = (
    select(Host.os)
    .where(VulnerabilityGeneric.host_id == Host.id)
    .correlate(VulnerabilityGeneric)
    .scalar_subquery()
)
_service_inner_os = aliased(Host, name='host_inner_os')
_service_os_query = (
    select(_service_inner_os.os)
    .where(VulnerabilityGeneric.service_id == Service.id)
    .where(_service_inner_os.id == Service.host_id)
    .correlate(VulnerabilityGeneric)
    .scalar_subquery()
)
VulnerabilityGeneric.target_host_os = column_property(
    case(
        (VulnerabilityGeneric.host_id.isnot(None), _host_os_query),
        (VulnerabilityGeneric.service_id.isnot(None), _service_os_query),
    ),
    deferred=True,
)


class CopilotMessageLog(db.Model):
    __tablename__ = 'copilot_message_log'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('faraday_user.id'), nullable=False, index=True)
    workspace_name = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.now, index=True)
    user_message = Column(Text, nullable=False)
    assistant_reply = Column(Text, nullable=True)
    tool_calls = Column(JSONType, nullable=True)
    input_tokens = Column(Integer, nullable=False, default=0)
    output_tokens = Column(Integer, nullable=False, default=0)
    cache_read_tokens = Column(Integer, nullable=False, default=0)
    cache_write_tokens = Column(Integer, nullable=False, default=0)
    cost_usd = Column(Float, nullable=False, default=0.0)
    model_id = Column(Text, nullable=True)
    status = Column(Text, nullable=False, default='success')
    error_message = Column(Text, nullable=True)


# We have to import this after all models are defined
import faraday.server.events  # noqa F401
