"""Add Phase 14E composite performance indexes for live queues and patient feedback

Revision ID: d4f7e1c2b803
Revises: c8e4b2a9d315
Create Date: 2026-12-03 23:19:00.000000

"""
from alembic import op


# revision identifiers, used by Alembic.
revision = 'd4f7e1c2b803'
down_revision = 'c8e4b2a9d315'
branch_labels = None
depends_on = None


def upgrade():
    op.create_index(
        'ix_queue_tickets_queue_status_issued',
        'queue_tickets',
        ['queue_id', 'status', 'issued_at'],
        unique=False,
    )
    op.create_index(
        'ix_queue_tickets_queue_status_completed',
        'queue_tickets',
        ['queue_id', 'status', 'completed_at'],
        unique=False,
    )
    op.create_index(
        'ix_patient_feedback_hosp_mod_created',
        'patient_feedback',
        ['hospital_id', 'moderation_status', 'created_at'],
        unique=False,
    )


def downgrade():
    op.drop_index('ix_patient_feedback_hosp_mod_created', table_name='patient_feedback')
    op.drop_index('ix_queue_tickets_queue_status_completed', table_name='queue_tickets')
    op.drop_index('ix_queue_tickets_queue_status_issued', table_name='queue_tickets')
