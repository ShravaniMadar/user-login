import os
import re
import secrets
import sqlite3
from contextlib import closing

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db.sqlite")

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


def init_db():
    """Delete db.sqlite if it exists, then create it again."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("""
            CREATE TABLE users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name     TEXT NOT NULL,
                email         TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("csrf_token", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "The form expired. Reload the page and try again.")


@app.route("/")
def index():
    tab = "register" if request.args.get("tab") == "register" else "login"
    return render_template("index.html", tab=tab)


@app.route("/register", methods=["POST"])
def register():
    name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    error = None

    if len(name) < 2:
        error = "Enter your full name."
    elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        error = "Enter a valid email address."
    elif len(password) < 8:
        error = "Use a password of at least 8 characters."
    elif password != request.form.get("confirm", ""):
        error = "The passwords do not match."
    else:
        try:
            with closing(sqlite3.connect(DB_PATH)) as conn, conn:
                conn.execute(
                    "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(password)),
                )
        except sqlite3.IntegrityError:
            error = "That email is already registered."

    if error:
        flash(error, "danger")
        return redirect(url_for("index", tab="register"))

    flash("Registration successful. You can now log in.", "success")
    return redirect(url_for("index"))


@app.route("/login", methods=["POST"])
def login():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    with closing(sqlite3.connect(DB_PATH)) as conn:
        user = conn.execute(
            "SELECT id, full_name, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()

    if user and check_password_hash(user[2], password):
        session.clear()
        session["user_id"] = user[0]
        session["user_name"] = user[1]
    else:
        flash("Incorrect email or password.", "danger")

    return redirect(url_for("index"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have logged out.", "success")
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    # The reloader is off so the database isn't wiped again on every code change
    app.run(debug=True, use_reloader=False)