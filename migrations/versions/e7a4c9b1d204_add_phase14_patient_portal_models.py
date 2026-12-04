"""Add Phase 14 patient discovery, queue, timings, and feedback models

Revision ID: e7a4c9b1d204
Revises: 66601be0d9d6
Create Date: 2026-11-27 17:10:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e7a4c9b1d204'
down_revision = '66601be0d9d6'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('equipment', schema=None) as batch_op:
        batch_op.add_column(sa.Column('is_public_listed', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.add_column(sa.Column('public_summary', sa.Text(), nullable=True))
        batch_op.create_index(batch_op.f('ix_equipment_is_public_listed'), ['is_public_listed'], unique=False)

    op.create_table(
        'public_hospital_profiles',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('public_name', sa.String(length=200), nullable=True),
        sa.Column('tagline', sa.String(length=255), nullable=True),
        sa.Column('public_summary', sa.Text(), nullable=True),
        sa.Column('accreditations_text', sa.String(length=255), nullable=True),
        sa.Column('emergency_guidance', sa.Text(), nullable=True),
        sa.Column('public_phone', sa.String(length=50), nullable=True),
        sa.Column('public_email', sa.String(length=255), nullable=True),
        sa.Column('public_address', sa.String(length=255), nullable=True),
        sa.Column('last_verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_public_hospital_profiles_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_public_hospital_profiles')),
        sa.UniqueConstraint('hospital_id', name=op.f('uq_public_hospital_profiles_hospital_id')),
    )
    with op.batch_alter_table('public_hospital_profiles', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_public_hospital_profiles_is_published'), ['is_published'], unique=False)

    op.create_table(
        'doctor_profiles',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('department_id', sa.Integer(), nullable=False),
        sa.Column('full_name', sa.String(length=150), nullable=False),
        sa.Column('qualifications', sa.String(length=255), nullable=True),
        sa.Column('specialization', sa.String(length=150), nullable=False),
        sa.Column('experience_years', sa.Integer(), nullable=True),
        sa.Column('consultation_summary', sa.Text(), nullable=True),
        sa.Column('photo_path', sa.String(length=255), nullable=True),
        sa.Column('availability_status', sa.String(length=40), server_default='Schedule Only', nullable=False),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['department_id'], ['departments.id'], name=op.f('fk_doctor_profiles_department_id_departments'), ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_doctor_profiles_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_doctor_profiles')),
    )
    with op.batch_alter_table('doctor_profiles', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_doctor_profiles_availability_status'), ['availability_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_profiles_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_profiles_full_name'), ['full_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_profiles_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_profiles_is_active'), ['is_active'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_profiles_is_published'), ['is_published'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_profiles_specialization'), ['specialization'], unique=False)

    op.create_table(
        'doctor_schedules',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('doctor_id', sa.Integer(), nullable=False),
        sa.Column('day_of_week', sa.Integer(), nullable=False),
        sa.Column('start_time', sa.Time(), nullable=False),
        sa.Column('end_time', sa.Time(), nullable=False),
        sa.Column('slot_type', sa.String(length=40), server_default='Scheduled OPD', nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['doctor_id'], ['doctor_profiles.id'], name=op.f('fk_doctor_schedules_doctor_id_doctor_profiles'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_doctor_schedules')),
    )
    with op.batch_alter_table('doctor_schedules', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_doctor_schedules_day_of_week'), ['day_of_week'], unique=False)
        batch_op.create_index(batch_op.f('ix_doctor_schedules_doctor_id'), ['doctor_id'], unique=False)

    op.create_table(
        'medical_services',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('department_id', sa.Integer(), nullable=False),
        sa.Column('service_code', sa.String(length=50), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('category', sa.String(length=80), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('preparation_notes', sa.Text(), nullable=True),
        sa.Column('appointment_required', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('operating_hours_summary', sa.String(length=200), nullable=True),
        sa.Column('published_price', sa.Numeric(precision=12, scale=2), nullable=True),
        sa.Column('price_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('admin_availability_status', sa.String(length=40), server_default='Unavailable', nullable=False),
        sa.Column('personnel_confirmed', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['department_id'], ['departments.id'], name=op.f('fk_medical_services_department_id_departments'), ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_medical_services_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_medical_services')),
        sa.UniqueConstraint('hospital_id', 'service_code', name='uq_medical_services_hospital_code'),
    )
    with op.batch_alter_table('medical_services', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_medical_services_admin_availability_status'), ['admin_availability_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_category'), ['category'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_is_active'), ['is_active'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_is_published'), ['is_published'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_name'), ['name'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_services_service_code'), ['service_code'], unique=False)

    op.create_table(
        'medical_service_equipment',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('medical_service_id', sa.Integer(), nullable=False),
        sa.Column('equipment_id', sa.Integer(), nullable=False),
        sa.Column('is_required', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['equipment_id'], ['equipment.id'], name=op.f('fk_medical_service_equipment_equipment_id_equipment'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['medical_service_id'], ['medical_services.id'], name=op.f('fk_medical_service_equipment_medical_service_id_medical_services'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_medical_service_equipment')),
        sa.UniqueConstraint('medical_service_id', 'equipment_id', name='uq_med_service_eq_pair'),
    )
    with op.batch_alter_table('medical_service_equipment', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_medical_service_equipment_equipment_id'), ['equipment_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_medical_service_equipment_medical_service_id'), ['medical_service_id'], unique=False)

    op.create_table(
        'condition_keyword_mappings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('department_id', sa.Integer(), nullable=False),
        sa.Column('medical_service_id', sa.Integer(), nullable=True),
        sa.Column('keyword', sa.String(length=120), nullable=False),
        sa.Column('specialty_name', sa.String(length=120), nullable=False),
        sa.Column('guidance_note', sa.Text(), nullable=True),
        sa.Column('is_emergency_warning', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('reviewed_by_user_id', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['department_id'], ['departments.id'], name=op.f('fk_condition_keyword_mappings_department_id_departments'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_condition_keyword_mappings_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['medical_service_id'], ['medical_services.id'], name=op.f('fk_condition_keyword_mappings_medical_service_id_medical_services'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['reviewed_by_user_id'], ['users.id'], name=op.f('fk_condition_keyword_mappings_reviewed_by_user_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_condition_keyword_mappings')),
    )
    with op.batch_alter_table('condition_keyword_mappings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_condition_keyword_mappings_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_condition_keyword_mappings_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_condition_keyword_mappings_is_published'), ['is_published'], unique=False)
        batch_op.create_index(batch_op.f('ix_condition_keyword_mappings_keyword'), ['keyword'], unique=False)
        batch_op.create_index(batch_op.f('ix_condition_keyword_mappings_medical_service_id'), ['medical_service_id'], unique=False)

    op.create_table(
        'department_timings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('department_id', sa.Integer(), nullable=True),
        sa.Column('service_unit_type', sa.String(length=60), nullable=False),
        sa.Column('unit_name', sa.String(length=150), nullable=False),
        sa.Column('day_of_week', sa.Integer(), nullable=False),
        sa.Column('opens_at', sa.Time(), nullable=True),
        sa.Column('closes_at', sa.Time(), nullable=True),
        sa.Column('is_closed', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_24_7', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['department_id'], ['departments.id'], name=op.f('fk_department_timings_department_id_departments'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_department_timings_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_department_timings')),
    )
    with op.batch_alter_table('department_timings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_department_timings_day_of_week'), ['day_of_week'], unique=False)
        batch_op.create_index(batch_op.f('ix_department_timings_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_department_timings_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_department_timings_is_published'), ['is_published'], unique=False)
        batch_op.create_index(batch_op.f('ix_department_timings_service_unit_type'), ['service_unit_type'], unique=False)

    op.create_table(
        'hospital_holidays',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('holiday_date', sa.Date(), nullable=False),
        sa.Column('title', sa.String(length=150), nullable=False),
        sa.Column('affects_emergency', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('is_published', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_hospital_holidays_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_hospital_holidays')),
    )
    with op.batch_alter_table('hospital_holidays', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_hospital_holidays_holiday_date'), ['holiday_date'], unique=False)
        batch_op.create_index(batch_op.f('ix_hospital_holidays_hospital_id'), ['hospital_id'], unique=False)

    op.create_table(
        'patient_accounts',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('display_name', sa.String(length=120), nullable=False),
        sa.Column('password_hash', sa.String(length=255), nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_patient_accounts')),
        sa.UniqueConstraint('email', name=op.f('uq_patient_accounts_email')),
    )

    op.create_table(
        'queue_tickets',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('department_id', sa.Integer(), nullable=False),
        sa.Column('medical_service_id', sa.Integer(), nullable=True),
        sa.Column('patient_account_id', sa.Integer(), nullable=True),
        sa.Column('token_number', sa.String(length=40), nullable=False),
        sa.Column('access_code_hash', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('issued_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('checked_in_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('called_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('service_started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('issued_by_user_id', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['department_id'], ['departments.id'], name=op.f('fk_queue_tickets_department_id_departments'), ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_queue_tickets_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['issued_by_user_id'], ['users.id'], name=op.f('fk_queue_tickets_issued_by_user_id_users'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['medical_service_id'], ['medical_services.id'], name=op.f('fk_queue_tickets_medical_service_id_medical_services'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['patient_account_id'], ['patient_accounts.id'], name=op.f('fk_queue_tickets_patient_account_id_patient_accounts'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_queue_tickets')),
    )
    with op.batch_alter_table('queue_tickets', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_queue_tickets_department_id'), ['department_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_medical_service_id'), ['medical_service_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_patient_account_id'), ['patient_account_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_tickets_token_number'), ['token_number'], unique=False)

    op.create_table(
        'queue_status_events',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('ticket_id', sa.Integer(), nullable=False),
        sa.Column('from_status', sa.String(length=30), nullable=True),
        sa.Column('to_status', sa.String(length=30), nullable=False),
        sa.Column('changed_by_user_id', sa.Integer(), nullable=True),
        sa.Column('occurred_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('notes', sa.String(length=255), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['changed_by_user_id'], ['users.id'], name=op.f('fk_queue_status_events_changed_by_user_id_users'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['ticket_id'], ['queue_tickets.id'], name=op.f('fk_queue_status_events_ticket_id_queue_tickets'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_queue_status_events')),
    )
    with op.batch_alter_table('queue_status_events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_queue_status_events_occurred_at'), ['occurred_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_status_events_ticket_id'), ['ticket_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_queue_status_events_to_status'), ['to_status'], unique=False)

    op.create_table(
        'patient_feedback',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('patient_account_id', sa.Integer(), nullable=True),
        sa.Column('queue_ticket_id', sa.Integer(), nullable=True),
        sa.Column('cleanliness_rating', sa.Integer(), nullable=False),
        sa.Column('staff_rating', sa.Integer(), nullable=False),
        sa.Column('wait_time_rating', sa.Integer(), nullable=False),
        sa.Column('equipment_rating', sa.Integer(), nullable=False),
        sa.Column('overall_rating', sa.Integer(), nullable=False),
        sa.Column('comment', sa.Text(), nullable=True),
        sa.Column('is_verified_visit', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('moderation_status', sa.String(length=30), server_default='Published', nullable=False),
        sa.Column('moderation_reason', sa.String(length=255), nullable=True),
        sa.Column('moderated_by_user_id', sa.Integer(), nullable=True),
        sa.Column('admin_response', sa.Text(), nullable=True),
        sa.Column('responded_by_user_id', sa.Integer(), nullable=True),
        sa.Column('responded_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospitals.id'], name=op.f('fk_patient_feedback_hospital_id_hospitals'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['moderated_by_user_id'], ['users.id'], name=op.f('fk_patient_feedback_moderated_by_user_id_users'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['patient_account_id'], ['patient_accounts.id'], name=op.f('fk_patient_feedback_patient_account_id_patient_accounts'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['queue_ticket_id'], ['queue_tickets.id'], name=op.f('fk_patient_feedback_queue_ticket_id_queue_tickets'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['responded_by_user_id'], ['users.id'], name=op.f('fk_patient_feedback_responded_by_user_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_patient_feedback')),
    )
    with op.batch_alter_table('patient_feedback', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_patient_feedback_hospital_id'), ['hospital_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_patient_feedback_moderation_status'), ['moderation_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_patient_feedback_patient_account_id'), ['patient_account_id'], unique=False)


def downgrade():
    op.drop_table('patient_feedback')
    op.drop_table('queue_status_events')
    op.drop_table('queue_tickets')
    op.drop_table('patient_accounts')
    op.drop_table('hospital_holidays')
    op.drop_table('department_timings')
    op.drop_table('condition_keyword_mappings')
    op.drop_table('medical_service_equipment')
    op.drop_table('medical_services')
    op.drop_table('doctor_schedules')
    op.drop_table('doctor_profiles')
    op.drop_table('public_hospital_profiles')
    with op.batch_alter_table('equipment', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_equipment_is_public_listed'))
        batch_op.drop_column('public_summary')
        batch_op.drop_column('is_public_listed')
