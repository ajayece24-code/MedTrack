"""Add Phase 14C service queues and queue ticket tracking fields

Revision ID: b2f91c4a8e10
Revises: e7a4c9b1d204
Create Date: 2026-12-02 20:45:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b2f91c4a8e10'
down_revision = 'e7a4c9b1d204'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'service_queues',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('department_id', sa.Integer(), nullable=True),
        sa.Column('medical_service_id', sa.Integer(), nullable=True),
        sa.Column('queue_code', sa.String(length=30), nullable=False),
        sa.Column('name', sa.String(length=150), nullable=False),
        sa.Column('queue_type', sa.String(length=60), nullable=False),
        sa.Column('status', sa.String(length=20), server_default='Open', nullable=False),
        sa.Column('active_counters', sa.Integer(), server_default='1', nullable=False),
        sa.Column('pause_reason', sa.String(length=255), nullable=True),
        sa.Column('operating_hours_summary', sa.String(length=200), nullable=True),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('is_demo', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('last_status_changed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['department_id'], ['departments.id'], name=op.f('fk_service_queues_department_id_departments'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_service_queues_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['medical_service_id'], ['medical_services.id'], name=op.f('fk_service_queues_medical_service_id_medical_services'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_service_queues')),
        sa.UniqueConstraint('hospital_id', 'queue_code', name='uq_service_queues_hospital_code'),
    )
    with op.batch_alter_table('service_queues', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_service_queues_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_is_active'), ['is_active'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_is_demo'), ['is_demo'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_is_published'), ['is_published'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_medical_service_id'), ['medical_service_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_queue_code'), ['queue_code'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_queue_type'), ['queue_type'], unique=False)
        batch_op.create_index(batch_op.f('ix_service_queues_status'), ['status'], unique=False)

    with op.batch_alter_table('queue_tickets', schema=None) as batch_op:
        batch_op.alter_column('department_id', existing_type=sa.Integer(), nullable=True)
        batch_op.add_column(sa.Column('queue_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('operating_date', sa.Date(), nullable=True))
        batch_op.add_column(sa.Column('priority_level', sa.String(length=20), server_default='Standard', nullable=False))
        batch_op.add_column(sa.Column('is_demo', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.create_foreign_key(
            op.f('fk_queue_tickets_queue_id_service_queues'),
            'service_queues',
            ['queue_id'],
            ['id'],
            ondelete='CASCADE',
        )
        batch_op.create_index(batch_op.f('ix_queue_tickets_is_demo'), ['is_demo'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_operating_date'), ['operating_date'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_priority_level'), ['priority_level'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_queue_id'), ['queue_id'], unique=False)
        batch_op.create_unique_constraint(
            'uq_queue_tickets_hosp_queue_day_token',
            ['hospital_id', 'queue_id', 'operating_date', 'token_number'],
        )


def downgrade():
    with op.batch_alter_table('queue_tickets', schema=None) as batch_op:
        batch_op.drop_constraint('uq_queue_tickets_hosp_queue_day_token', type_='unique')
        batch_op.drop_index(batch_op.f('ix_queue_tickets_queue_id'))
        batch_op.drop_index(batch_op.f('ix_queue_tickets_priority_level'))
        batch_op.drop_index(batch_op.f('ix_queue_tickets_operating_date'))
        batch_op.drop_index(batch_op.f('ix_queue_tickets_is_demo'))
        batch_op.drop_constraint(op.f('fk_queue_tickets_queue_id_service_queues'), type_='foreignkey')
        batch_op.drop_column('is_demo')
        batch_op.drop_column('priority_level')
        batch_op.drop_column('operating_date')
        batch_op.drop_column('queue_id')

    op.drop_table('service_queues')
