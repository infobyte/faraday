"""use the text type for the FaradAI GOAL and INSTRUCTION params

The string type of faraday-agent-parameters-types accepts up to 256 characters, which is
too short for a FaradAI goal or instruction. The new text type accepts up to 8192.
add_cloud_agent_scanner does not update an agent that was already added, so the
cloud agents of existing instances keep "string" in their params until this migration.

Only params that still say "string" are changed, so it can run more than once. It is plain
SQL, which also makes it work with `alembic upgrade --sql`.

Revision ID: 5c1e8a7d3b94
Revises: 2820045ab99e
Create Date: 2026-12-04 00:00:00.000000+00:00

"""
from alembic import op

# revision identifiers, used by Alembic.
revision = '5c1e8a7d3b94'
down_revision = '2820045ab99e'
branch_labels = None
depends_on = None

FARADAI_SLUGS = ('faradai', 'faradai-triage')
PARAM_NAMES = ('INSTRUCTION', 'GOAL')


def _change_param_type(from_type, to_type):
    slugs = ', '.join(f"'{slug}'" for slug in FARADAI_SLUGS)
    for param_name in PARAM_NAMES:
        # Every interpolated value is a constant of this module, never user input
        op.execute(
            "UPDATE cloud_agent "  # nosec B608
            f"SET params = jsonb_set(params, '{{{param_name},type}}', '\"{to_type}\"') "
            f"WHERE lower(slug) IN ({slugs}) "
            f"AND params -> '{param_name}' ->> 'type' = '{from_type}'"
        )


def upgrade():
    _change_param_type('string', 'text')


def downgrade():
    _change_param_type('text', 'string')
