"""Phase 14B/14C Non-Production Synthetic Patient Discovery & Live Queue Demo Seeder."""

from datetime import date, time, timedelta, timezone
import os
import time as _time

from flask import current_app
from sqlalchemy import func
from sqlalchemy.exc import DBAPIError, OperationalError

from extensions import db
from models import (
    ConditionKeywordMapping,
    Department,
    DepartmentTiming,
    DoctorProfile,
    DoctorSchedule,
    Equipment,
    Hospital,
    HospitalHoliday,
    MedicalService,
    MedicalServiceEquipment,
    PatientFeedback,
    PublicHospitalProfile,
    QueueStatusEvent,
    QueueTicket,
    ServiceQueue,
    utcnow,
)
from security import hash_reset_token
from seed_demo import DEMO_HOSPITAL_CODE, DEMO_MARKER
from services.patient_portal import EXCLUDED_PUBLIC_STATUSES
from services.queue_analytics import _resolve_tz, build_public_queues_payload, build_rush_hour_analytics


def _is_transient_db_disconnect(exc):
    """Return True when a SQLAlchemy exception represents a transient DB disconnection."""
    if isinstance(exc, DBAPIError) and getattr(exc, "connection_invalidated", False):
        return True
    if isinstance(exc, OperationalError):
        msg = str(exc).lower()
        transient_markers = (
            "server closed the connection",
            "consuming input failed",
            "connection",
            "eof",
            "timeout",
            "timed out",
            "broken pipe",
            "reset by peer",
            "ssl",
            "terminating connection",
        )
        return any(marker in msg for marker in transient_markers)
    return False


def _run_db_step_with_retry(step_fn, max_retries=3, base_delay=0.5):
    """Execute a transactional DB step with rollback, pool disposal, and bounded disconnect retries."""
    attempt = 0
    while True:
        try:
            return step_fn()
        except (OperationalError, DBAPIError) as exc:
            db.session.rollback()
            if not _is_transient_db_disconnect(exc) or attempt >= max_retries:
                raise
            attempt += 1
            db.session.remove()
            try:
                db.engine.dispose()
            except Exception:
                pass
            _time.sleep(base_delay * attempt)
        except Exception:
            db.session.rollback()
            raise


def _assert_non_production():
    is_prod = False
    try:
        if current_app and current_app.config.get("IS_PRODUCTION"):
            is_prod = True
    except RuntimeError:
        pass
    env_flag = (os.environ.get("MEDTRACK_ENV") or os.environ.get("FLASK_ENV") or "").strip().lower()
    if env_flag == "production" or is_prod:
        raise RuntimeError(
            "Refusing to run patient/queue demo simulation in production mode (MEDTRACK_ENV=production)."
        )


def _get_or_create_dept(hospital_id, name):
    dept = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital_id, name=name)
    ).scalar_one_or_none()
    if dept is None:
        dept = Department(hospital_id=hospital_id, name=name, is_active=True)
        db.session.add(dept)
        db.session.flush()
    return dept


def publish_demo_equipment_for_hospital(hosp):
    """Idempotently publish a representative non-production subset of DEMO-HOSP-01 equipment."""
    _assert_non_production()
    if hosp is None or hosp.code != DEMO_HOSPITAL_CODE:
        raise ValueError("Demo equipment publication is restricted strictly to DEMO-HOSP-01.")

    candidates = db.session.execute(
        db.select(Equipment)
        .filter(
            Equipment.hospital_id == hosp.id,
            ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES),
        )
        .order_by(Equipment.department_id.asc(), Equipment.id.asc())
    ).scalars().all()

    selected = []
    seen_depts = set()
    for eq in candidates:
        if eq.department_id not in seen_depts:
            selected.append(eq)
            seen_depts.add(eq.department_id)
    for eq in candidates:
        if len(selected) >= 12:
            break
        if eq not in selected:
            selected.append(eq)

    updated = 0
    for eq in selected:
        changed = False
        if not eq.is_public_listed:
            eq.is_public_listed = True
            changed = True
        if not eq.public_summary:
            dept_lbl = eq.department_name or "hospital"
            cat_lbl = eq.category_name or "clinical technology"
            eq.public_summary = (
                f"[DEMO] Clinical {cat_lbl.lower()} system assigned to {dept_lbl} "
                "supporting scheduled diagnostic evaluations and hospital patient care."
            )
            changed = True
        if changed:
            updated += 1
    db.session.flush()
    return selected, updated


def seed_patient_demo_data():
    """Idempotently populate synthetic patient discovery & 14-day queue analytics on DEMO-HOSP-01."""
    _assert_non_production()
    stats = {"created": {}, "skipped": {}}

    def inc(bucket, key, n=1):
        stats[bucket][key] = stats[bucket].get(key, 0) + n

    hosp = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    if hosp is None:
        raise ValueError(
            f"Demo hospital '{DEMO_HOSPITAL_CODE}' not found. Run 'flask seed-demo' first or seed in a demo DB."
        )

    # 1. PublicHospitalProfile
    pub = db.session.execute(
        db.select(PublicHospitalProfile).filter_by(hospital_id=hosp.id)
    ).scalar_one_or_none()
    if pub is None:
        pub = PublicHospitalProfile(
            hospital_id=hosp.id,
            is_published=True,
            public_name=f"{DEMO_MARKER} MedTrack Multi-Speciality Hospital",
            tagline="Synthetic Demonstration Hospital Portal & Live Queue Telemetry",
            public_summary=(
                "[DEMO] Simulated multi-speciality hospital profile showcasing doctor schedules, "
                "verified diagnostic services, transparent equipment readiness, and live queue wait analytics."
            ),
            accreditations_text="[DEMO] NABH Synthetic Demonstration Standard",
            last_verified_at=utcnow(),
        )
        db.session.add(pub)
        inc("created", "public_profile")
    else:
        if not pub.is_published:
            pub.is_published = True
        if DEMO_MARKER not in (pub.public_name or ""):
            pub.public_name = f"{DEMO_MARKER} {hosp.name}"
        pub.last_verified_at = utcnow()
        inc("skipped", "public_profile")
    db.session.flush()

    # 2. Departments
    dept_names = ["Cardiology", "Radiology", "Emergency", "Pediatrics", "Laboratory"]
    dept_map = {name: _get_or_create_dept(hosp.id, name) for name in dept_names}

    # 3. Synthetic Doctors + Schedules
    doctor_specs = [
        ("Dr. [DEMO] Ananya Rao", "Interventional Cardiology", "MD, DM (Cardiology)", 14, "Cardiology", "Available", "Outpatient heart rhythm & ECG evaluation desk."),
        ("Dr. [DEMO] Vikram Menon", "Diagnostic Radiology", "MD (Radiology)", 11, "Radiology", "Available", "Imaging & ultrasound diagnostic consultations."),
        ("Dr. [DEMO] Priya Nair", "General Pediatrics", "MD (Pediatrics)", 9, "Pediatrics", "Schedule Only", "Routine pediatric outpatient clinic."),
        ("Dr. [DEMO] Rohan Deshmukh", "Emergency Medicine", "MD (Emergency Med)", 12, "Emergency", "Available", "Acute triage & emergency assessment coverage."),
        ("Dr. [DEMO] Meera Iyer", "Clinical Pathology", "MD (Pathology)", 10, "Laboratory", "Available", "Diagnostic hematology & biochemistry verification."),
    ]
    for full_name, spec, qual, exp, dept_name, avail_st, summary in doctor_specs:
        existing_doc = db.session.execute(
            db.select(DoctorProfile).filter_by(hospital_id=hosp.id, full_name=full_name)
        ).scalar_one_or_none()
        if existing_doc is None:
            doc = DoctorProfile(
                hospital_id=hosp.id,
                department_id=dept_map[dept_name].id,
                full_name=full_name,
                specialization=spec,
                qualifications=qual,
                experience_years=exp,
                consultation_summary=summary,
                availability_status=avail_st,
                is_published=True,
                is_active=True,
            )
            db.session.add(doc)
            db.session.flush()
            for wd in range(0, 6):
                db.session.add(
                    DoctorSchedule(
                        doctor_id=doc.id,
                        day_of_week=wd,
                        start_time=time(9, 0),
                        end_time=time(16, 30),
                        slot_type="OPD",
                        is_active=True,
                    )
                )
            inc("created", "doctors")
        else:
            inc("skipped", "doctors")

    # 4. Publish curated subset of existing synthetic DEMO-HOSP-01 equipment (never production hospital!)
    demo_eq_list, eq_pub_updated = publish_demo_equipment_for_hospital(hosp)
    if eq_pub_updated:
        inc("created", "public_equipment_flags", eq_pub_updated)
    elif demo_eq_list:
        inc("skipped", "public_equipment_flags", len(demo_eq_list))

    # 5. Medical Services + Department-matched Equipment links
    svc_specs = [
        (
            "DEMO-SVC-OPD",
            "[DEMO] Cardiology Outpatient Consultation",
            "Specialist Consultation",
            "Cardiology",
            "09:00-16:30 Mon-Sat",
            False,
            True,
            45.00,
            "Cardiovascular evaluation covering symptom review, blood pressure assessment, and cardiac care planning.",
            "Bring prior prescriptions, recent blood reports, and previous ECG tracings if available.",
        ),
        (
            "DEMO-SVC-ECG",
            "[DEMO] 12-Lead Diagnostic ECG",
            "Cardiac Diagnostic",
            "Cardiology",
            "08:30-17:30 Mon-Sat",
            False,
            True,
            25.00,
            "Non-invasive 12-lead surface electrocardiogram recording heart electrical rhythm for physician review.",
            "Avoid lotions or oils on the chest before testing; wear comfortable two-piece clothing.",
        ),
        (
            "DEMO-SVC-RAD",
            "[DEMO] Digital Diagnostic X-Ray",
            "Radiology Imaging",
            "Radiology",
            "08:00-20:00 Mon-Sat",
            False,
            True,
            55.00,
            "High-resolution digital radiography supporting orthopedic, chest, and diagnostic outpatient imaging.",
            "Inform the radiographer if there is any possibility of pregnancy and remove metallic accessories.",
        ),
        (
            "DEMO-SVC-LAB",
            "[DEMO] Complete Blood Count & Metabolic Panel",
            "Clinical Laboratory",
            "Laboratory",
            "07:30-19:00 Mon-Sat",
            False,
            True,
            30.00,
            "Automated hematology and biochemistry screening from a standard venous blood draw.",
            "Confirm with the ordering desk whether 8–10 hours of overnight fasting applies to your panel.",
        ),
    ]
    svc_map = {}
    for code, name, cat, dept_name, hrs, appt_req, pers_conf, fee, desc, prep in svc_specs:
        dept_obj = dept_map[dept_name]
        svc = db.session.execute(
            db.select(MedicalService).filter_by(hospital_id=hosp.id, service_code=code)
        ).scalar_one_or_none()
        if svc is None:
            svc = MedicalService(
                hospital_id=hosp.id,
                department_id=dept_obj.id,
                service_code=code,
                name=name,
                category=cat,
                description=desc,
                preparation_notes=prep,
                operating_hours_summary=hrs,
                appointment_required=appt_req,
                personnel_confirmed=pers_conf,
                admin_availability_status="Available",
                price_published=True,
                published_price=fee,
                is_published=True,
                is_active=True,
            )
            db.session.add(svc)
            db.session.flush()
            inc("created", "medical_services")
        else:
            if not svc.description or "Synthetic demonstration clinical service" in svc.description:
                svc.description = desc
                svc.preparation_notes = prep
            inc("skipped", "medical_services")

        # Ensure linked public equipment exists idempotently
        existing_links = db.session.execute(
            db.select(MedicalServiceEquipment).filter_by(medical_service_id=svc.id)
        ).scalars().all()
        if not existing_links and demo_eq_list:
            dept_match = [e for e in demo_eq_list if e.department_id == dept_obj.id]
            eq_pick = dept_match[0] if dept_match else demo_eq_list[len(svc_map) % len(demo_eq_list)]
            db.session.add(
                MedicalServiceEquipment(
                    medical_service_id=svc.id,
                    equipment_id=eq_pick.id,
                    is_required=True,
                )
            )
            inc("created", "service_equipment_links")
        svc_map[code] = svc

    # 6. Department Timings (Mon-Sat open + Sunday explicitly Closed) + Upcoming Holiday
    timing_specs = [
        ("General OPD Registration", "General OPD", None, time(8, 30), time(17, 0)),
        ("Cardiology Clinic", "Specialist Consultation", "Cardiology", time(9, 0), time(16, 30)),
        ("Diagnostic Laboratory", "Diagnostic Lab", "Laboratory", time(7, 30), time(19, 0)),
        ("Radiology Imaging Suite", "Radiology", "Radiology", time(8, 0), time(20, 0)),
    ]
    for unit_name, unit_type, dname, opens, closes in timing_specs:
        existing_days = {
            r.day_of_week
            for r in db.session.execute(
                db.select(DepartmentTiming).filter_by(hospital_id=hosp.id, unit_name=unit_name)
            ).scalars().all()
        }
        if not existing_days:
            for wd in range(0, 7):
                db.session.add(
                    DepartmentTiming(
                        hospital_id=hosp.id,
                        department_id=dept_map[dname].id if dname else None,
                        unit_name=unit_name,
                        service_unit_type=unit_type,
                        day_of_week=wd,
                        opens_at=opens if wd < 6 else None,
                        closes_at=closes if wd < 6 else None,
                        is_closed=(wd == 6),
                        is_published=True,
                    )
                )
            inc("created", "department_timings")
        else:
            if 6 not in existing_days:
                db.session.add(
                    DepartmentTiming(
                        hospital_id=hosp.id,
                        department_id=dept_map[dname].id if dname else None,
                        unit_name=unit_name,
                        service_unit_type=unit_type,
                        day_of_week=6,
                        opens_at=None,
                        closes_at=None,
                        is_closed=True,
                        is_published=True,
                    )
                )
            inc("skipped", "department_timings")

    future_holiday_date = (utcnow().date() + timedelta(days=21))
    existing_hol = db.session.execute(
        db.select(HospitalHoliday).filter_by(hospital_id=hosp.id, holiday_date=future_holiday_date)
    ).scalar_one_or_none()
    if existing_hol is None:
        db.session.add(
            HospitalHoliday(
                hospital_id=hosp.id,
                holiday_date=future_holiday_date,
                title="[DEMO] Scheduled Outpatient Maintenance Half-Day",
                affects_emergency=False,
                is_published=True,
                notes="Emergency services operate normally; routine OPD closed.",
            )
        )
        inc("created", "holidays")
    else:
        inc("skipped", "holidays")

    # 7. Condition Keyword Mappings
    kw_specs = [
        ("chest pain", "Cardiology Consultation", "Cardiology", "DEMO-SVC-ECG", True, "Seek immediate Emergency evaluation for sudden or severe chest pain."),
        ("blood test", "Laboratory Diagnostics", "Laboratory", "DEMO-SVC-LAB", False, "Fasting may apply for metabolic lipid panels."),
        ("fracture", "Radiology & X-Ray", "Radiology", "DEMO-SVC-RAD", True, "Proceed directly to Emergency/Trauma if severe injury or bleeding exists."),
    ]
    for kw, spec_name, dname, svc_code, is_emg, note in kw_specs:
        ex_kw = db.session.execute(
            db.select(ConditionKeywordMapping).filter_by(hospital_id=hosp.id, keyword=kw)
        ).scalar_one_or_none()
        if ex_kw is None:
            db.session.add(
                ConditionKeywordMapping(
                    hospital_id=hosp.id,
                    department_id=dept_map[dname].id,
                    medical_service_id=svc_map[svc_code].id,
                    keyword=kw,
                    specialty_name=spec_name,
                    guidance_note=note,
                    is_emergency_warning=is_emg,
                    is_published=True,
                )
            )
            inc("created", "condition_keywords")
        else:
            inc("skipped", "condition_keywords")

    # 8. Synthetic Service Queues + 14-day Completed Rush-Hour History + Today's Live Demo Tokens
    queue_specs = [
        ("Q-OPD", "[DEMO] General OPD Desk Queue", "General OPD", None, None, 2, "Mon-Sat 08:30-17:00", 8),
        ("Q-CARD", "[DEMO] Cardiology Consultation Queue", "Specialist Consultation", "Cardiology", "DEMO-SVC-OPD", 2, "Mon-Sat 09:00-16:30", 14),
        ("Q-RAD", "[DEMO] Radiology X-Ray Queue", "Radiology", "Radiology", "DEMO-SVC-RAD", 2, "Daily 08:00-20:00", 11),
        ("Q-LAB", "[DEMO] Diagnostic Lab Phlebotomy Queue", "Diagnostic Lab", "Laboratory", "DEMO-SVC-LAB", 3, "Daily 07:30-19:00", 7),
        ("Q-ECG", "[DEMO] 12-Lead ECG Service Queue", "Medical Service", "Cardiology", "DEMO-SVC-ECG", 1, "Mon-Sat 08:30-18:00", 9),
    ]
    # Persist portal metadata and service queues before batched ticket generation
    db.session.commit()

    tz = _resolve_tz(hosp.timezone)
    now_local = utcnow().astimezone(tz)
    demo_lookup_hash = hash_reset_token("DEMO42")
    hosp_id = hosp.id
    batch_size = 100

    queue_metas = []
    for qcode, qname, qtype, dname, scode, counters, hrs_text, base_service_min in queue_specs:
        sq = db.session.execute(
            db.select(ServiceQueue).filter_by(hospital_id=hosp_id, queue_code=qcode)
        ).scalar_one_or_none()
        if sq is None:
            sq = ServiceQueue(
                hospital_id=hosp_id,
                department_id=dept_map[dname].id if dname else None,
                medical_service_id=svc_map[scode].id if scode else None,
                queue_code=qcode,
                name=qname,
                queue_type=qtype,
                status="Open",
                active_counters=counters,
                operating_hours_summary=hrs_text,
                is_published=True,
                is_active=True,
                is_demo=True,
                last_status_changed_at=utcnow(),
            )
            db.session.add(sq)
            db.session.commit()
            inc("created", "service_queues")
        else:
            inc("skipped", "service_queues")
        queue_metas.append((sq.id, sq.department_id, sq.medical_service_id, qcode, base_service_min))

    for queue_id, dept_id, svc_id, qcode, base_service_min in queue_metas:
        prefix = qcode.replace("Q-", "")
        rush_hours = [8, 9, 9, 10, 10, 10, 11, 11, 13, 15, 15, 16, 18]
        planned_specs = []
        for day_offset in range(13, 0, -1):
            op_day = (now_local - timedelta(days=day_offset)).date()
            for seq_idx, hr in enumerate(rush_hours, start=1):
                if op_day.weekday() == 6 and hr >= 14:
                    continue
                issued_local = now_local.replace(
                    year=op_day.year,
                    month=op_day.month,
                    day=op_day.day,
                    hour=hr,
                    minute=(seq_idx * 4) % 55,
                    second=0,
                    microsecond=0,
                )
                issued_utc = issued_local.astimezone(timezone.utc)
                wait_min = 18 + (seq_idx % 7) if hr in {9, 10, 11} else 7 + (seq_idx % 5)
                svc_min = base_service_min + (seq_idx % 4)
                started_utc = issued_utc + timedelta(minutes=wait_min)
                done_utc = started_utc + timedelta(minutes=svc_min)
                planned_specs.append(
                    {
                        "bucket": "historical_demo_tickets",
                        "operating_date": op_day,
                        "token_number": f"{prefix}-{day_offset:02d}{seq_idx:02d}",
                        "priority_level": "Priority" if seq_idx % 7 == 0 else "Standard",
                        "status": "Completed",
                        "issued_at": issued_utc,
                        "checked_in_at": issued_utc + timedelta(minutes=1),
                        "called_at": started_utc - timedelta(minutes=2),
                        "service_started_at": started_utc,
                        "completed_at": done_utc,
                        "event_occurred_at": done_utc,
                        "event_notes": "[DEMO] Synthetic historical completion for rush-hour analytics.",
                    }
                )

        today_op = now_local.date()
        today_active_specs = [
            (f"{prefix}-901", "In Service", "Standard", 18),
            (f"{prefix}-902", "Called", "Priority", 14),
            (f"{prefix}-903", "Waiting", "Standard", 10),
            (f"{prefix}-904", "Waiting", "Standard", 6),
            (f"{prefix}-905", "Checked In", "Standard", 3),
        ]
        for tok_num, st, prio, mins_ago in today_active_specs:
            iss = utcnow() - timedelta(minutes=mins_ago)
            planned_specs.append(
                {
                    "bucket": "today_active_demo_tickets",
                    "operating_date": today_op,
                    "token_number": tok_num,
                    "priority_level": prio,
                    "status": st,
                    "issued_at": iss,
                    "checked_in_at": iss + timedelta(minutes=1),
                    "called_at": iss + timedelta(minutes=3) if st in {"Called", "In Service"} else None,
                    "service_started_at": iss + timedelta(minutes=4) if st == "In Service" else None,
                    "completed_at": None,
                    "event_occurred_at": iss,
                    "event_notes": "[DEMO] Simulated active today queue token.",
                }
            )

        # Heal any previously committed tickets whose QueueStatusEvent was interrupted mid-run
        def _heal_missing_events():
            existing_rows = db.session.execute(
                db.select(QueueTicket.id, QueueTicket.operating_date, QueueTicket.token_number).filter_by(
                    queue_id=queue_id
                )
            ).all()
            existing_map = {(r.operating_date, r.token_number): r.id for r in existing_rows}
            if not existing_map:
                return 0
            existing_event_ids = set(
                db.session.execute(
                    db.select(QueueStatusEvent.ticket_id).filter(
                        QueueStatusEvent.ticket_id.in_(list(existing_map.values()))
                    )
                ).scalars().all()
            )
            spec_by_key = {(s["operating_date"], s["token_number"]): s for s in planned_specs}
            healed_events = []
            for key, tid in existing_map.items():
                if tid not in existing_event_ids and key in spec_by_key:
                    sp = spec_by_key[key]
                    healed_events.append(
                        QueueStatusEvent(
                            ticket_id=tid,
                            from_status=None,
                            to_status=sp["status"],
                            occurred_at=sp["event_occurred_at"],
                            notes=sp["event_notes"],
                        )
                    )
            if healed_events:
                db.session.add_all(healed_events)
                db.session.commit()
            return len(healed_events)

        healed_cnt = _run_db_step_with_retry(_heal_missing_events)
        if healed_cnt:
            inc("created", "healed_queue_events", healed_cnt)

        # Insert remaining missing tickets + events in bounded, idempotent batches
        for start_idx in range(0, len(planned_specs), batch_size):
            chunk = planned_specs[start_idx : start_idx + batch_size]

            def _insert_chunk(specs_chunk=chunk):
                existing_keys = set(
                    db.session.execute(
                        db.select(QueueTicket.operating_date, QueueTicket.token_number).filter_by(
                            queue_id=queue_id
                        )
                    ).all()
                )
                to_insert = [
                    sp for sp in specs_chunk if (sp["operating_date"], sp["token_number"]) not in existing_keys
                ]
                skipped_cnt = len(specs_chunk) - len(to_insert)
                if not to_insert:
                    return 0, 0, skipped_cnt

                ticket_objs = [
                    QueueTicket(
                        hospital_id=hosp_id,
                        queue_id=queue_id,
                        department_id=dept_id,
                        medical_service_id=svc_id,
                        operating_date=sp["operating_date"],
                        token_number=sp["token_number"],
                        access_code_hash=demo_lookup_hash,
                        priority_level=sp["priority_level"],
                        status=sp["status"],
                        is_demo=True,
                        issued_at=sp["issued_at"],
                        checked_in_at=sp["checked_in_at"],
                        called_at=sp["called_at"],
                        service_started_at=sp["service_started_at"],
                        completed_at=sp["completed_at"],
                    )
                    for sp in to_insert
                ]
                db.session.add_all(ticket_objs)
                # Single batched flush (insertmanyvalues) populates primary keys without per-row round trips
                db.session.flush()

                event_objs = [
                    QueueStatusEvent(
                        ticket_id=t_obj.id,
                        from_status=None,
                        to_status=sp["status"],
                        occurred_at=sp["event_occurred_at"],
                        notes=sp["event_notes"],
                    )
                    for t_obj, sp in zip(ticket_objs, to_insert)
                ]
                db.session.add_all(event_objs)
                db.session.commit()

                hist_cnt = sum(1 for sp in to_insert if sp["bucket"] == "historical_demo_tickets")
                today_cnt = len(to_insert) - hist_cnt
                return hist_cnt, today_cnt, skipped_cnt

            hist_created, today_created, chunk_skipped = _run_db_step_with_retry(_insert_chunk)
            if hist_created:
                inc("created", "historical_demo_tickets", hist_created)
            if today_created:
                inc("created", "today_active_demo_tickets", today_created)
            if chunk_skipped:
                inc("skipped", "demo_tickets", chunk_skipped)

    return stats


def verify_patient_demo_data():
    """Verify synthetic patient portal, live queue counts, and rush-hour analytics."""
    hosp = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    assert hosp is not None, "DEMO hospital missing."
    pub = db.session.execute(
        db.select(PublicHospitalProfile).filter_by(hospital_id=hosp.id, is_published=True)
    ).scalar_one_or_none()
    assert pub is not None, "DEMO hospital public profile is not published."

    queues_payload = build_public_queues_payload(hospital_id=hosp.id)
    assert queues_payload["queue_count"] >= 5, f"Expected >= 5 demo queues, got {queues_payload['queue_count']}"
    assert queues_payload["total_waiting"] >= 5, "Expected active waiting demo tokens."
    assert all(not q["insufficient_data"] for q in queues_payload["queues"]), "Demo queues should have >= 3 completed durations."

    rush = build_rush_hour_analytics(hospital_id=hosp.id, published_only=True)
    assert not rush["insufficient_data"], "Rush-hour analytics should have >= 10 samples."
    assert rush["includes_demo_data"] is True

    pub_eq_count = db.session.execute(
        db.select(func.count(Equipment.id)).filter(
            Equipment.hospital_id == hosp.id,
            Equipment.is_public_listed.is_(True),
            ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES),
        )
    ).scalar_one()
    assert pub_eq_count >= 1, "Expected published demo equipment records."

    return {
        "hospital": f"{hosp.name} ({hosp.code})",
        "published_equipment": pub_eq_count,
        "published_queues": queues_payload["queue_count"],
        "total_waiting_tokens": queues_payload["total_waiting"],
        "total_in_service": queues_payload["total_serving"],
        "rush_hour_samples_30d": rush["sample_size"],
        "demo_lookup_access_code_hint": "DEMO42 (use with e.g. OPD-903 on /queue/track)",
    }


def update_demo_hospital_timezone():
    """Safely update ONLY DEMO-HOSP-01 to Asia/Kolkata without mutating historical UTC timestamps."""
    _assert_non_production()
    hosp = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    if hosp is None:
        raise RuntimeError(f"Demo hospital '{DEMO_HOSPITAL_CODE}' not found.")

    old_tz = hosp.timezone
    changed = False
    if hosp.timezone != "Asia/Kolkata":
        hosp.timezone = "Asia/Kolkata"
        changed = True
    if not hosp.country or hosp.country == "Synthetic Country [DEMO]":
        hosp.country = "India [DEMO]"
        changed = True

    prof = db.session.execute(
        db.select(PublicHospitalProfile).filter_by(hospital_id=hosp.id)
    ).scalar_one_or_none()
    if prof is not None:
        prof.last_verified_at = utcnow()
        prof.show_transparency_metrics = True
        prof.show_feedback_section = True
        if prof.accreditations_text and DEMO_MARKER in prof.accreditations_text:
            prof.accreditation_verified = True

    db.session.commit()
    return {
        "hospital_code": hosp.code,
        "old_timezone": old_tz,
        "new_timezone": hosp.timezone,
        "country": hosp.country,
        "changed": changed,
    }


def seed_demo_feedback_data():
    """Idempotently seed mixed positive, neutral, and constructive [DEMO] patient reviews on DEMO-HOSP-01."""
    _assert_non_production()
    hosp = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    if hosp is None:
        raise RuntimeError(f"Demo hospital '{DEMO_HOSPITAL_CODE}' not found. Run seed-demo first.")

    prof = db.session.execute(
        db.select(PublicHospitalProfile).filter_by(hospital_id=hosp.id)
    ).scalar_one_or_none()
    if prof is None:
        raise RuntimeError("DEMO-HOSP-01 public profile not found. Run seed-patient-demo first.")
    prof.show_feedback_section = True
    prof.show_transparency_metrics = True

    existing_demo = db.session.execute(
        db.select(PatientFeedback).filter_by(hospital_id=hosp.id, is_demo=True)
    ).scalars().all()
    if len(existing_demo) >= 4:
        db.session.commit()
        return {"created": 0, "skipped": len(existing_demo), "hospital": hosp.code}

    used_ticket_ids = set(
        db.session.execute(
            db.select(PatientFeedback.queue_ticket_id).filter(PatientFeedback.queue_ticket_id.isnot(None))
        ).scalars().all()
    )
    completed_tickets = db.session.execute(
        db.select(QueueTicket)
        .filter(
            QueueTicket.hospital_id == hosp.id,
            QueueTicket.is_demo.is_(True),
            QueueTicket.status == "Completed",
            ~QueueTicket.id.in_(used_ticket_ids) if used_ticket_ids else db.true(),
        )
        .order_by(QueueTicket.id.desc())
        .limit(4)
    ).scalars().all()

    depts = {
        d.name.lower(): d
        for d in db.session.execute(
            db.select(Department).filter_by(hospital_id=hosp.id, is_active=True)
        ).scalars().all()
    }
    svcs = db.session.execute(
        db.select(MedicalService).filter_by(hospital_id=hosp.id, is_published=True, is_active=True)
    ).scalars().all()

    def _find_dept(keyword):
        for name_key, obj in depts.items():
            if keyword in name_key:
                return obj
        return next(iter(depts.values()), None)

    now = utcnow()
    templates = [
        {
            "key": "MRI wait time update",
            "ticket": completed_tickets[0] if len(completed_tickets) > 0 else None,
            "dept": _find_dept("radiolog"),
            "svc": next((s for s in svcs if "mri" in s.name.lower()), None),
            "cleanliness": 5,
            "staff": 4,
            "wait": 5,
            "equipment": 5,
            "overall": 5,
            "comment": "[DEMO] Clear MRI wait time update on the live token display and prompt technician handoff after check-in.",
            "response": "[DEMO] Thank you for your verified visit feedback. Our Radiology team monitors live queue pacing daily.",
            "age_hours": 18,
        },
        {
            "key": "Cardiology hygiene maintained",
            "ticket": completed_tickets[1] if len(completed_tickets) > 1 else None,
            "dept": _find_dept("cardiol"),
            "svc": next((s for s in svcs if "echo" in s.name.lower()), None),
            "cleanliness": 5,
            "staff": 5,
            "wait": 4,
            "equipment": 4,
            "overall": 4,
            "comment": "[DEMO] Cardiology consultation started close to the published estimate and waiting area hygiene was well maintained.",
            "response": None,
            "age_hours": 42,
        },
        {
            "key": "Pathology morning queue",
            "ticket": None,
            "dept": _find_dept("pathol") or _find_dept("lab"),
            "svc": next((s for s in svcs if "cbc" in s.name.lower() or "panel" in s.name.lower()), None),
            "cleanliness": 4,
            "staff": 3,
            "wait": 2,
            "equipment": 4,
            "overall": 3,
            "comment": "[DEMO] Sample collection equipment was modern and tidy, though mid-morning registration took slightly longer than listed.",
            "response": None,
            "age_hours": 72,
        },
        {
            "key": "Afternoon registration bottleneck",
            "ticket": None,
            "dept": _find_dept("emerg") or _find_dept("general"),
            "svc": None,
            "cleanliness": 3,
            "staff": 3,
            "wait": 1,
            "equipment": 4,
            "overall": 2,
            "comment": "[DEMO] Peak registration desk waited over 35 minutes; displaying counter delay notices earlier would help visitors plan.",
            "response": "[DEMO] We acknowledge this peak-hour bottleneck feedback and are testing dedicated counter triage notices.",
            "age_hours": 96,
        },
    ]

    existing_comments = {(r.comment or "") for r in existing_demo}
    created = 0
    skipped = 0
    for item in templates:
        if any(item["key"].lower() in c.lower() for c in existing_comments):
            skipped += 1
            continue
        tix = item["ticket"]
        created_at = now - timedelta(hours=item["age_hours"])
        fb = PatientFeedback(
            hospital_id=hosp.id,
            department_id=item["dept"].id if item["dept"] else None,
            medical_service_id=item["svc"].id if item["svc"] else None,
            queue_ticket_id=tix.id if tix is not None else None,
            cleanliness_rating=item["cleanliness"],
            staff_rating=item["staff"],
            wait_time_rating=item["wait"],
            equipment_rating=item["equipment"],
            overall_rating=item["overall"],
            comment=item["comment"],
            is_verified_visit=tix is not None,
            is_demo=True,
            moderation_status="Published",
            moderation_reason="Seeded synthetic demonstration review [DEMO].",
            admin_response=item["response"],
            responded_at=(created_at + timedelta(hours=3)) if item["response"] else None,
            created_at=created_at,
        )
        db.session.add(fb)
        created += 1

    db.session.commit()
    return {"created": created, "skipped": skipped, "hospital": hosp.code}


def verify_demo_feedback_data():
    """Verify DEMO-HOSP-01 Asia/Kolkata timezone, synthetic reviews, and trust/comparison services."""
    from services.hospital_trust import (
        build_hospital_comparison_matrix,
        build_hospital_profile_payload,
        compute_hospital_feedback_summary,
        compute_hospital_transparency_metrics,
    )

    hosp = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    assert hosp is not None, "DEMO-HOSP-01 missing."
    assert hosp.timezone == "Asia/Kolkata", f"Expected DEMO-HOSP-01 timezone 'Asia/Kolkata', got '{hosp.timezone}'"

    fb_summary = compute_hospital_feedback_summary(hosp.id)
    assert fb_summary["has_reviews"] and fb_summary["total_count"] >= 4, "Expected >= 4 seeded [DEMO] feedback reviews."
    assert fb_summary["verified_count"] >= 1, "Expected >= 1 Verified Visit [DEMO] review."
    assert fb_summary["unverified_count"] >= 1, "Expected >= 1 Unverified [DEMO] review."
    assert fb_summary["is_demo_ratings"] is True, "Expected DEMO rating indicator when only [DEMO] reviews exist."

    transp = compute_hospital_transparency_metrics(hosp)
    assert transp["active_asset_count"] > 0
    profile_payload = build_hospital_profile_payload(hosp.id)
    assert profile_payload is not None and profile_payload["transparency"] is not None
    cmp_payload = build_hospital_comparison_matrix(selected_ids=[hosp.id])
    assert len(cmp_payload["compared"]) >= 1

    return {
        "hospital": f"{hosp.name} ({hosp.code})",
        "timezone": hosp.timezone,
        "demo_reviews": fb_summary["total_count"],
        "verified_demo_reviews": fb_summary["verified_count"],
        "avg_overall": fb_summary["avg_overall"],
        "maintenance_compliance_pct": transp["maintenance_compliance_pct"],
        "calibration_compliance_pct": transp["calibration_compliance_pct"],
    }


def remove_patient_demo_data():
    """Safely remove ONLY explicitly marked synthetic patient portal, queue, & [DEMO] feedback records."""
    _assert_non_production()
    deleted = {}

    hosp = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    if hosp is None:
        return {"status": 0}

    deleted["demo_feedback"] = db.session.execute(
        db.delete(PatientFeedback).filter_by(hospital_id=hosp.id, is_demo=True)
    ).rowcount

    demo_tix_ids = db.session.execute(
        db.select(QueueTicket.id).filter_by(hospital_id=hosp.id, is_demo=True)
    ).scalars().all()
    if demo_tix_ids:
        deleted["queue_status_events"] = db.session.execute(
            db.delete(QueueStatusEvent).where(QueueStatusEvent.ticket_id.in_(demo_tix_ids))
        ).rowcount
        deleted["queue_tickets"] = db.session.execute(
            db.delete(QueueTicket).where(QueueTicket.id.in_(demo_tix_ids))
        ).rowcount

    deleted["service_queues"] = db.session.execute(
        db.delete(ServiceQueue).filter_by(hospital_id=hosp.id, is_demo=True)
    ).rowcount

    demo_docs = db.session.execute(
        db.select(DoctorProfile.id).filter(
            DoctorProfile.hospital_id == hosp.id,
            DoctorProfile.full_name.ilike(f"%{DEMO_MARKER}%"),
        )
    ).scalars().all()
    if demo_docs:
        deleted["doctor_schedules"] = db.session.execute(
            db.delete(DoctorSchedule).where(DoctorSchedule.doctor_id.in_(demo_docs))
        ).rowcount
        deleted["doctors"] = db.session.execute(
            db.delete(DoctorProfile).where(DoctorProfile.id.in_(demo_docs))
        ).rowcount

    deleted["condition_keywords"] = db.session.execute(
        db.delete(ConditionKeywordMapping).filter_by(hospital_id=hosp.id)
    ).rowcount

    demo_svcs = db.session.execute(
        db.select(MedicalService.id).filter(
            MedicalService.hospital_id == hosp.id,
            MedicalService.service_code.ilike("DEMO-SVC-%"),
        )
    ).scalars().all()
    if demo_svcs:
        deleted["service_equipment_links"] = db.session.execute(
            db.delete(MedicalServiceEquipment).where(MedicalServiceEquipment.medical_service_id.in_(demo_svcs))
        ).rowcount
        deleted["medical_services"] = db.session.execute(
            db.delete(MedicalService).where(MedicalService.id.in_(demo_svcs))
        ).rowcount

    db.session.commit()
    return deleted


def bootstrap_isolated_demo_environment(*, demo_password=None, confirm_isolated_demo=False):
    """Controlled one-time initializer for a strictly isolated public demonstration deployment.

    Enforces 5 independent safeguards so synthetic data can NEVER be inserted into a real hospital
    production database or weak production runtime.
    """
    _assert_non_production()

    deploy_mode = (os.environ.get("APP_DEPLOYMENT_MODE") or "").strip().lower()
    demo_flag = (os.environ.get("DEMO_MODE") or "").strip().lower() in {"1", "true", "yes", "on"}
    bootstrap_token = (os.environ.get("ALLOW_ONE_TIME_DEMO_BOOTSTRAP") or "").strip()
    try:
        if current_app:
            deploy_mode = (current_app.config.get("APP_DEPLOYMENT_MODE") or deploy_mode).strip().lower()
            demo_flag = bool(current_app.config.get("DEMO_MODE", demo_flag))
            bootstrap_token = (
                current_app.config.get("ALLOW_ONE_TIME_DEMO_BOOTSTRAP") or bootstrap_token
            ).strip()
    except RuntimeError:
        pass

    if deploy_mode != "demo" or not demo_flag:
        raise RuntimeError(
            "Controlled demo bootstrap requires APP_DEPLOYMENT_MODE=demo and DEMO_MODE=true."
        )
    if bootstrap_token != "YES_ISOLATED_DEMO_ONLY" or not confirm_isolated_demo:
        raise RuntimeError(
            "Controlled demo bootstrap requires ALLOW_ONE_TIME_DEMO_BOOTSTRAP=YES_ISOLATED_DEMO_ONLY "
            "and explicit confirmation (--confirm-isolated-demo)."
        )

    from models import User
    from seed import ensure_reference_data
    from seed_demo import DEMO_USERS_SPEC, seed_demo_data, verify_demo_data

    demo_usernames = {u[0] for u in DEMO_USERS_SPEC}
    non_demo_hospitals = db.session.execute(
        db.select(Hospital.id).filter(Hospital.code != DEMO_HOSPITAL_CODE)
    ).scalars().all()
    if non_demo_hospitals:
        has_real_assets = db.session.execute(
            db.select(Equipment.id).filter(Equipment.hospital_id.in_(non_demo_hospitals)).limit(1)
        ).scalar_one_or_none()
        has_real_docs = db.session.execute(
            db.select(DoctorProfile.id).filter(DoctorProfile.hospital_id.in_(non_demo_hospitals)).limit(1)
        ).scalar_one_or_none()
        has_real_svcs = db.session.execute(
            db.select(MedicalService.id).filter(MedicalService.hospital_id.in_(non_demo_hospitals)).limit(1)
        ).scalar_one_or_none()
        if has_real_assets or has_real_docs or has_real_svcs:
            raise RuntimeError(
                "Refusing to run demo bootstrap: database contains real non-demo hospital equipment, doctors, or services."
            )

    has_real_users = db.session.execute(
        db.select(User.id).filter(~User.username.in_(demo_usernames)).limit(1)
    ).scalar_one_or_none()
    has_real_feedback = db.session.execute(
        db.select(PatientFeedback.id).filter(PatientFeedback.is_demo.is_(False)).limit(1)
    ).scalar_one_or_none()
    if has_real_users or has_real_feedback:
        raise RuntimeError(
            "Refusing to run demo bootstrap: database contains non-demo user accounts or genuine patient feedback."
        )

    def _step_core_seed():
        ensure_reference_data()
        return seed_demo_data(demo_password=demo_password)

    core_stats = _run_db_step_with_retry(_step_core_seed)

    def _step_publish_eq():
        hosp_obj = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
        sel_eq, upd_eq = publish_demo_equipment_for_hospital(hosp_obj)
        db.session.commit()
        return len(sel_eq), upd_eq

    published_eq_count, updated_eq = _run_db_step_with_retry(_step_publish_eq)
    portal_stats = seed_patient_demo_data()
    tz_stats = _run_db_step_with_retry(update_demo_hospital_timezone)
    fb_stats = _run_db_step_with_retry(seed_demo_feedback_data)

    core_verify = _run_db_step_with_retry(verify_demo_data)
    portal_verify = _run_db_step_with_retry(verify_patient_demo_data)
    fb_verify = _run_db_step_with_retry(verify_demo_feedback_data)
    return {
        "core_created": core_stats["created"],
        "published_equipment": published_eq_count,
        "updated_equipment": updated_eq,
        "portal_created": portal_stats["created"],
        "timezone": tz_stats["new_timezone"],
        "feedback_created": fb_stats["created"],
        "verified_hospital": core_verify["hospital"],
        "verified_queues": portal_verify["published_queues"],
        "verified_reviews": fb_verify["demo_reviews"],
    }
