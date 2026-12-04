"""Add Phase 14D feedback department/service/demo links and hospital trust transparency settings

Revision ID: c8e4b2a9d315
Revises: b2f91c4a8e10
Create Date: 2026-12-02 23:20:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c8e4b2a9d315'
down_revision = 'b2f91c4a8e10'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('public_hospital_profiles', schema=None) as batch_op:
        batch_op.add_column(sa.Column('accreditation_verified', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.add_column(sa.Column('hero_image_path', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('show_transparency_metrics', sa.Boolean(), server_default=sa.true(), nullable=False))
        batch_op.add_column(sa.Column('show_feedback_section', sa.Boolean(), server_default=sa.true(), nullable=False))

    with op.batch_alter_table('patient_feedback', schema=None) as batch_op:
        batch_op.add_column(sa.Column('department_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('medical_service_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('is_demo', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.create_foreign_key(
            op.f('fk_patient_feedback_department_id_departments'),
            'departments',
            ['department_id'],
            ['id'],
            ondelete='SET NULL',
        )
        batch_op.create_foreign_key(
            op.f('fk_patient_feedback_medical_service_id_medical_services'),
            'medical_services',
            ['medical_service_id'],
            ['id'],
            ondelete='SET NULL',
        )
        batch_op.create_index(batch_op.f('ix_patient_feedback_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_patient_feedback_medical_service_id'), ['medical_service_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_patient_feedback_is_demo'), ['is_demo'], unique=False)
        batch_op.create_unique_constraint('uq_patient_feedback_queue_ticket', ['queue_ticket_id'])


def downgrade():
    with op.batch_alter_table('patient_feedback', schema=None) as batch_op:
        batch_op.drop_constraint('uq_patient_feedback_queue_ticket', type_='unique')
        batch_op.drop_index(batch_op.f('ix_patient_feedback_is_demo'))
        batch_op.drop_index(batch_op.f('ix_patient_feedback_medical_service_id'))
        batch_op.drop_index(batch_op.f('ix_patient_feedback_department_id'))
        batch_op.drop_constraint(op.f('fk_patient_feedback_medical_service_id_medical_services'), type_='foreignkey')
        batch_op.drop_constraint(op.f('fk_patient_feedback_department_id_departments'), type_='foreignkey')
        batch_op.drop_column('is_demo')
        batch_op.drop_column('medical_service_id')
        batch_op.drop_column('department_id')

    with op.batch_alter_table('public_hospital_profiles', schema=None) as batch_op:
        batch_op.drop_column('show_feedback_section')
        batch_op.drop_column('show_transparency_metrics')
        batch_op.drop_column('hero_image_path')
        batch_op.drop_column('accreditation_verified')
