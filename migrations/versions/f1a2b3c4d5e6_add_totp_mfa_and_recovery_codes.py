"""Add Phase 15B.1 TOTP Multi-Factor Authentication columns and recovery codes table

Revision ID: f1a2b3c4d5e6
Revises: d4f7e1c2b803
Create Date: 2026-12-04 21:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f1a2b3c4d5e6'
down_revision = 'd4f7e1c2b803'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('mfa_enabled', sa.Boolean(), server_default=sa.false(), nullable=False)
        )
        batch_op.add_column(
            sa.Column('mfa_secret_encrypted', sa.Text(), nullable=True)
        )
        batch_op.add_column(
            sa.Column('mfa_enrolled_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column('mfa_last_verified_step', sa.BigInteger(), nullable=True)
        )
        batch_op.add_column(
            sa.Column('mfa_failed_attempts', sa.Integer(), server_default='0', nullable=False)
        )
        batch_op.add_column(
            sa.Column('mfa_locked_until', sa.DateTime(timezone=True), nullable=True)
        )

    op.create_table(
        'user_recovery_codes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('code_hash', sa.String(length=255), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_user_recovery_codes_user_id', 'user_recovery_codes', ['user_id'], unique=False)


def downgrade():
    op.drop_index('ix_user_recovery_codes_user_id', table_name='user_recovery_codes')
    op.drop_table('user_recovery_codes')

    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_column('mfa_locked_until')
        batch_op.drop_column('mfa_failed_attempts')
        batch_op.drop_column('mfa_last_verified_step')
        batch_op.drop_column('mfa_enrolled_at')
        batch_op.drop_column('mfa_secret_encrypted')
        batch_op.drop_column('mfa_enabled')
