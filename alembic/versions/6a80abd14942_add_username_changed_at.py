"""add username changed at

Revision ID: 6a80abd14942
Revises: b4ff74051169
Create Date: 2026-12-11 22:50:31.387899

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6a80abd14942'
down_revision: Union[str, Sequence[str], None] = 'b4ff74051169'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        'users',
        sa.Column(
            'username_changed_at',
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('users', 'username_changed_at')
