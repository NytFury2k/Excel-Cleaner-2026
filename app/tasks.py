"""Async jobs: Celery + Redis when available, synchronous fallback otherwise.

`run_job_sync(job_id)` is the real worker — the Celery task just calls it.
The web app tries Redis; if the broker is unreachable it runs the job
in-process so a local demo still works with no infrastructure.
"""
import json
import os
from datetime import datetime

from celery import Celery

from config import Config

celery_app = Celery("excel_cleaner", broker=Config.CELERY_BROKER_URL,
                    backend=Config.CELERY_RESULT_BACKEND)


def redis_available():
    if Config.USE_CELERY == "off":
        return False
    try:
        import redis

        r = redis.Redis.from_url(Config.CELERY_BROKER_URL, socket_connect_timeout=2)
        return bool(r.ping())
    except Exception:
        return False


def run_job_sync(job_id, app):
    """Execute one cleaning job. `app` is the Flask app (for app context)."""
    from .cleaning import clean_dataframe, read_input, write_output
    from .models import Job, audit, db

    with app.app_context():
        job = db.session.get(Job, job_id)
        if not job:
            return
        job.status = "processing"
        db.session.commit()
        try:
            src = os.path.join(app.config["UPLOAD_FOLDER"], f"{job.id}_{job.filename}")
            df = read_input(src)
            dedup_cols = [c.strip() for c in job.dedup_columns.split(",") if c.strip()]
            cleaned, errors, stats = clean_dataframe(df, dedup_columns=dedup_cols)
            out_name = f"{job.id}_cleaned.csv"
            write_output(cleaned, os.path.join(app.config["OUTPUT_FOLDER"], out_name))
            job.output_filename = out_name
            job.stats_json = json.dumps(stats)
            job.error_report_json = json.dumps(errors)
            job.status = "completed"
            job.finished_at = datetime.utcnow()
            db.session.commit()
            audit(job.user_id, "job_completed", f"job {job.id}: {stats['rows_out']}/{stats['rows_in']} rows kept")
        except Exception as exc:  # noqa: BLE001 - surfaced on the job page
            job.status = "failed"
            job.error_message = str(exc)
            job.finished_at = datetime.utcnow()
            db.session.commit()
            audit(job.user_id, "job_failed", f"job {job.id}: {exc}")


@celery_app.task(bind=True, max_retries=2)
def run_job_celery(self, job_id):
    from . import create_app

    run_job_sync(job_id, create_app())
