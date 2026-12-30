"""Configuration. SQLite by default; set DATABASE_URL for PostgreSQL.

Example: DATABASE_URL=postgresql://user:pass@localhost:5432/excelcleaner
"""
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-me")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'app.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "instance", "uploads")
    OUTPUT_FOLDER = os.path.join(BASE_DIR, "instance", "outputs")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
    CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0")
    CELERY_RESULT_BACKEND = os.environ.get(
        "CELERY_RESULT_BACKEND", "redis://localhost:6379/0"
    )
    # If Redis is unreachable the app runs jobs synchronously (demo mode).
    USE_CELERY = os.environ.get("USE_CELERY", "auto").lower()  # auto | on | off
