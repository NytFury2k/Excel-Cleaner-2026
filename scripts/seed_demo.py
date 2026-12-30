"""Seed a demo admin account (demo only — change the password).

Usage: python scripts/seed_demo.py
"""
from app import create_app
from app.models import User, db

app = create_app()
with app.app_context():
    if not User.query.filter_by(email="admin@demo.local").first():
        u = User(email="admin@demo.local", name="Demo Admin", role="admin")
        u.set_password("demo1234")
        db.session.add(u)
        db.session.commit()
        print("Created demo admin: admin@demo.local / demo1234")
    else:
        print("Demo admin already exists.")
