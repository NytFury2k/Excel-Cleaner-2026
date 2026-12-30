import io
import os

import pytest

from app import create_app
from app.models import Job, User, db


@pytest.fixture
def client(tmp_path):
    app = create_app(overrides={
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path}/test.db",
        "USE_CELERY": "off",
    })
    with app.test_client() as c:
        with app.app_context():
            db.create_all()
        yield c


def register(client, email="a@test.com", name="Asha"):
    return client.post("/register", data={"name": name, "email": email, "password": "secret123"}, follow_redirects=True)


def test_register_first_user_is_admin_and_can_upload(client):
    r = register(client)
    assert r.status_code == 200
    assert b"Clean a file" in r.data
    csv = b"name,email,age\nAsha,asha@example.com,29\nBad,bad-email,thirty\n"
    r = client.post("/upload", data={"file": (io.BytesIO(csv), "t.csv"), "dedup_columns": "name,email"},
                    content_type="multipart/form-data", follow_redirects=True)
    assert r.status_code == 200
    assert b"completed" in r.data
    assert b"Rows out: 1" in r.data
    assert b"invalid email" in r.data


def test_user_cannot_see_another_users_job(client):
    register(client, "admin@test.com", "Admin")
    csv = b"name,email\nAsha,asha@example.com\n"
    client.post("/upload", data={"file": (io.BytesIO(csv), "t.csv")}, content_type="multipart/form-data")
    client.get("/logout")
    register(client, "user2@test.com", "User2")
    r = client.get("/jobs/1", follow_redirects=True)
    assert b"Job not found" in r.data


def test_non_admin_cannot_open_admin_page(client):
    register(client, "admin@test.com", "Admin")
    client.get("/logout")
    register(client, "user@test.com", "User")
    r = client.get("/admin", follow_redirects=True)
    assert b"do not have permission" in r.data
