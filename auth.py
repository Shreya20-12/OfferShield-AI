
from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from database import register_user, login_user, get_user_by_id
from extensions import limiter

import re

auth = Blueprint("auth", __name__)


# Email Validation
def is_valid_email(email):

    if len(email) > 254:
        return False

    pattern = r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'

    return re.fullmatch(pattern, email) is not None


# Register Route
@auth.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Empty Field Validation
        if not name or not email or not password or not confirm_password:
            flash("Please fill in all fields.")
            return redirect(url_for("auth.register"))

        # Name Validation
        if len(name) > 80:
            flash("Name must not exceed 80 characters.")
            return redirect(url_for("auth.register"))

        if not re.search(r'[A-Za-z]', name):
            flash("Please enter a valid name.")
            return redirect(url_for("auth.register"))

        # Email Validation
        if not is_valid_email(email):
            flash("Please enter a valid email address.")
            return redirect(url_for("auth.register"))

        # Password Validation
        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("auth.register"))

        if len(password) > 128:
            flash("Password must not exceed 128 characters.")
            return redirect(url_for("auth.register"))

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("auth.register"))

        # Save User
        if register_user(name, email, password):

            flash("Account created successfully. Please login.")
            return redirect(url_for("auth.login"))

        flash("This email is already registered.")
        return redirect(url_for("auth.register"))

    return render_template("register.html")


# Login Route with Rate Limiting
@auth.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter email and password.")
            return redirect(url_for("auth.login"))

        if not is_valid_email(email):
            flash("Please enter a valid email address.")
            return redirect(url_for("auth.login"))

        if len(password) > 128:
            flash("Invalid email or password.")
            return redirect(url_for("auth.login"))

        user = login_user(email, password)

        if user:

            session.clear()

            session["user_id"] = user["id"]
            session["user_name"] = user["name"]

            flash("Login successful!")
            return redirect(url_for("home"))

        flash("Invalid email or password.")
        return redirect(url_for("auth.login"))

    return render_template("login.html")


# User Dashboard
@auth.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        flash("Please login to access your dashboard.")
        return redirect(url_for("auth.login"))

    user = get_user_by_id(session["user_id"])

    if not user:
        session.clear()
        flash("Please login again.")
        return redirect(url_for("auth.login"))

    return render_template("dashboard.html", user=user)


# Logout
@auth.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out.")

    return redirect(url_for("welcome"))
