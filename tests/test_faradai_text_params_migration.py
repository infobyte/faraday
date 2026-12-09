import importlib.util
import io

from alembic.migration import MigrationContext
from alembic.operations import Operations

from faraday.server.config import FARADAY_BASE
from tests.factories import CloudAgentFactory

MIGRATION_PATH = FARADAY_BASE / 'migrations' / 'versions' / '5c1e8a7d3b94_faradai_long_text_params.py'


def load_migration():
    spec = importlib.util.spec_from_file_location('faradai_long_text_params', MIGRATION_PATH)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    return migration


def run_migration(session, direction):
    with Operations.context(MigrationContext.configure(session.connection())):
        getattr(load_migration(), direction)()
    session.expire_all()


def params_with_type(param_type):
    return {
        'INSTRUCTION': {'type': param_type, 'base': 'string', 'mandatory': True},
        'GOAL': {'type': param_type, 'base': 'string', 'mandatory': True},
        'TARGET': {'type': 'string', 'base': 'string', 'mandatory': False},
    }


def types_of(cloud_agent):
    return {name: data['type'] for name, data in cloud_agent.params.items()}


class TestFaradaiTextParamsMigration:

    def test_upgrade_changes_the_faradai_params_and_leaves_the_others(self, session):
        faradai = CloudAgentFactory.create(slug='faradai', params=params_with_type('string'))
        triage = CloudAgentFactory.create(slug='faradai-triage', params=params_with_type('string'))
        other = CloudAgentFactory.create(slug='nessus', params=params_with_type('string'))
        session.commit()

        run_migration(session, 'upgrade')

        assert types_of(faradai) == {'INSTRUCTION': 'text', 'GOAL': 'text', 'TARGET': 'string'}
        assert types_of(triage) == {'INSTRUCTION': 'text', 'GOAL': 'text', 'TARGET': 'string'}
        assert types_of(other) == {'INSTRUCTION': 'string', 'GOAL': 'string', 'TARGET': 'string'}

    def test_upgrade_keeps_the_rest_of_the_param_data(self, session):
        faradai = CloudAgentFactory.create(slug='faradai', params=params_with_type('string'))
        session.commit()

        run_migration(session, 'upgrade')

        assert faradai.params['GOAL'] == {'type': 'text', 'base': 'string', 'mandatory': True}

    def test_upgrade_can_run_twice(self, session):
        faradai = CloudAgentFactory.create(slug='faradai', params=params_with_type('string'))
        session.commit()

        run_migration(session, 'upgrade')
        run_migration(session, 'upgrade')

        assert types_of(faradai) == {'INSTRUCTION': 'text', 'GOAL': 'text', 'TARGET': 'string'}

    def test_upgrade_skips_agents_without_those_params(self, session):
        no_params = CloudAgentFactory.create(slug='faradai', params=None)
        only_goal = CloudAgentFactory.create(
            slug='faradai-triage', params={'GOAL': {'type': 'string', 'base': 'string', 'mandatory': True}})
        session.commit()

        run_migration(session, 'upgrade')

        assert no_params.params is None
        assert types_of(only_goal) == {'GOAL': 'text'}

    def test_upgrade_matches_the_slug_ignoring_case(self, session):
        faradai = CloudAgentFactory.create(slug='FaradAI', params=params_with_type('string'))
        session.commit()

        run_migration(session, 'upgrade')

        assert types_of(faradai)['GOAL'] == 'text'

    def test_downgrade_restores_the_string_type(self, session):
        faradai = CloudAgentFactory.create(slug='faradai', params=params_with_type('text'))
        other = CloudAgentFactory.create(slug='nessus', params=params_with_type('text'))
        session.commit()

        run_migration(session, 'downgrade')

        assert types_of(faradai) == {'INSTRUCTION': 'string', 'GOAL': 'string', 'TARGET': 'string'}
        assert types_of(other)['GOAL'] == 'text'

    def test_offline_mode_emits_the_statements(self):
        output = io.StringIO()
        context = MigrationContext.configure(
            dialect_name='postgresql', opts={'as_sql': True, 'output_buffer': output})

        with Operations.context(context):
            load_migration().upgrade()

        assert output.getvalue().count('UPDATE cloud_agent') == 2
