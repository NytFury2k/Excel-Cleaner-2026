import json
import os
from functools import wraps

from flask import (Blueprint, flash, jsonify, redirect, render_template,
                   request, send_from_directory, session, url_for)
from werkzeug.utils import secure_filename

from .models import AuditLog, Job, User, audit, db
from .tasks import redis_available, run_job_celery, run_job_sync

bp = Blueprint("main", __name__)
ALLOWED_EXT = {".csv", ".xlsx", ".xls"}


def current_user():
    uid = session.get("user_id")
    return db.session.get(User, uid) if uid else None


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not current_user():
            return redirect(url_for("main.login"))
        return f(*a, **k)
    return w


def role_required(*roles):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            u = current_user()
            if not u or u.role not in roles:
                flash("You do not have permission for that page.", "error")
                return redirect(url_for("main.dashboard"))
            return f(*a, **k)
        return w
    return deco


def visible_jobs(user):
    """Admins and managers see all jobs; users see only their own."""
    if user.role in ("admin", "manager"):
        return Job.query.order_by(Job.created_at.desc())
    return Job.query.filter_by(user_id=user.id).order_by(Job.created_at.desc())


@bp.route("/")
def index():
    return redirect(url_for("main.dashboard")) if current_user() else redirect(url_for("main.login"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        if User.query.filter_by(email=email).first():
            flash("An account with that email already exists.", "error")
        else:
            # First ever account becomes admin, so a fresh deploy has an owner.
            role = "admin" if User.query.count() == 0 else "user"
            u = User(email=email, name=request.form["name"].strip(), role=role)
            u.set_password(request.form["password"])
            db.session.add(u)
            db.session.commit()
            audit(u.id, "register", f"{email} registered as {role}")
            session["user_id"] = u.id
            return redirect(url_for("main.dashboard"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = User.query.filter_by(email=request.form["email"].strip().lower()).first()
        if u and u.check_password(request.form["password"]):
            session["user_id"] = u.id
            audit(u.id, "login", u.email)
            return redirect(url_for("main.dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    u = current_user()
    return render_template("dashboard.html", user=u, jobs=visible_jobs(u).limit(50).all())


@bp.route("/upload", methods=["POST"])
@login_required
def upload():
    u = current_user()
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choose a CSV or Excel file.", "error")
        return redirect(url_for("main.dashboard"))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_EXT:
        flash("Only .csv, .xlsx and .xls files are accepted.", "error")
        return redirect(url_for("main.dashboard"))
    dedup = request.form.get("dedup_columns", "").strip()
    job = Job(user_id=u.id, filename=secure_filename(f.filename), dedup_columns=dedup)
    db.session.add(job)
    db.session.commit()
    path = os.path.join(__import__("flask").current_app.config["UPLOAD_FOLDER"], f"{job.id}_{job.filename}")
    f.save(path)
    audit(u.id, "job_created", f"job {job.id}: {job.filename}")
    # Async via Celery/Redis when available, otherwise run synchronously.
    if redis_available():
        run_job_celery.delay(job.id)
    else:
        from flask import current_app
        run_job_sync(job.id, current_app._get_current_object())
    return redirect(url_for("main.job_detail", job_id=job.id))


@bp.route("/jobs/<int:job_id>")
@login_required
def job_detail(job_id):
    u = current_user()
    job = db.session.get(Job, job_id)
    if not job or (u.role == "user" and job.user_id != u.id):
        flash("Job not found.", "error")
        return redirect(url_for("main.dashboard"))
    return render_template("job.html", user=u, job=job,
                           stats=json.loads(job.stats_json or "{}"),
                           errors=json.loads(job.error_report_json or "[]"))


@bp.route("/jobs/<int:job_id>/download")
@login_required
def download(job_id):
    u = current_user()
    job = db.session.get(Job, job_id)
    if not job or not job.output_filename or (u.role == "user" and job.user_id != u.id):
        flash("Cleaned file not available.", "error")
        return redirect(url_for("main.dashboard"))
    audit(u.id, "download", f"job {job.id}: {job.output_filename}")
    from flask import current_app
    return send_from_directory(current_app.config["OUTPUT_FOLDER"],
                               job.output_filename, as_attachment=True)


@bp.route("/admin")
@login_required
@role_required("admin")
def admin():
    u = current_user()
    return render_template("admin.html", user=u, users=User.query.all(),
                           logs=AuditLog.query.order_by(AuditLog.created_at.desc()).limit(100).all())


@bp.route("/admin/users/<int:user_id>/role", methods=["POST"])
@login_required
@role_required("admin")
def set_role(user_id):
    target = db.session.get(User, user_id)
    role = request.form.get("role")
    if target and role in ("admin", "manager", "user"):
        target.role = role
        db.session.commit()
        audit(current_user().id, "role_change", f"user {target.email} -> {role}")
    return redirect(url_for("main.admin"))


@bp.route("/api/jobs/<int:job_id>")
@login_required
def api_job(job_id):
    job = db.session.get(Job, job_id)
    if not job:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": job.id, "status": job.status,
                    "stats": json.loads(job.stats_json or "{}")})
