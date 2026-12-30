
from flask import Flask, render_template, request, redirect, url_for, session, send_from_directory
from werkzeug.utils import secure_filename
from pypdf import PdfReader
from urllib.parse import urlparse
from functools import wraps
from uuid import uuid4
from flask_wtf.csrf import CSRFProtect

from auth import auth
from database import create_users_table
from extensions import limiter

import os
import re
import secrets


app = Flask(__name__)

# Security Settings
app.secret_key = os.environ.get("OFFERSHIELD_SECRET_KEY") or secrets.token_hex(32)

app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False

# Initialize Security
limiter.init_app(app)
csrf = CSRFProtect(app)

# Register Authentication
app.register_blueprint(auth)

# Create Database
create_users_table()


# Google Search Console Verification
@app.route("/google3f8d99ae13f256f8.html")
def google_site_verification():
    return send_from_directory(
        app.root_path,
        "google3f8d99ae13f256f8.html"
    )


# Login Required
def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        return function(*args, **kwargs)
    return wrapper


# Skills Database
SKILLS = [
    "Python", "Java", "C", "C++", "HTML", "CSS",
    "JavaScript", "SQL", "AWS", "Flask", "Git",
    "GitHub", "Communication"
]


# Detect Skills
def detect_skills(text):
    text = text.lower()
    found = []

    for skill in SKILLS:
        pattern = r'(?<!\w)' + re.escape(skill.lower()) + r'(?!\w)'
        if re.search(pattern, text):
            found.append(skill)

    return found


# PDF Upload Helper
def save_pdf(file):
    if not file or not file.filename:
        raise ValueError("Please select a PDF file.")

    filename = secure_filename(file.filename)

    if not filename or not filename.lower().endswith(".pdf"):
        raise ValueError("Only PDF files are allowed.")

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    unique_filename = str(uuid4()) + ".pdf"
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], unique_filename)

    file.save(filepath)

    return filepath, filename


# Home Page
@app.route("/")
def home():
    if "user_id" not in session:
        return render_template("welcome.html")

    return render_template(
        "index.html",
        user_name=session.get("user_name")
    )


# Welcome Page
@app.route("/welcome")
def welcome():
    if "user_id" in session:
        return redirect(url_for("home"))

    return render_template("welcome.html")


# Explore Features
@app.route("/explore-features")
@login_required
def explore_features():
    return render_template("features.html")


# Resume Checker
@app.route("/resume-checker", methods=["GET", "POST"])
@login_required
def resume_checker():

    if request.method == "POST":
        filepath = None

        try:
            file = request.files.get("resume")
            filepath, original_filename = save_pdf(file)

            reader = PdfReader(filepath)

            if reader.is_encrypted:
                return "Password-protected PDFs are not supported."

            resume_text = ""

            for page in reader.pages:
                resume_text += page.extract_text() or ""

            if not resume_text.strip():
                return "No readable text found in PDF."

            found_skills = detect_skills(resume_text)

            missing_skills = [
                skill for skill in SKILLS
                if skill not in found_skills
            ]

            score = round((len(found_skills) / len(SKILLS)) * 100)

            suggestions = [
                f"Consider adding {skill} if you have learned it."
                for skill in missing_skills
            ]

            if not suggestions:
                suggestions.append(
                    "All demo skills were detected in your resume."
                )

            return render_template(
                "resume_result.html",
                score=score,
                found_skills=found_skills,
                missing_skills=missing_skills,
                suggestions=suggestions
            )

        except ValueError as error:
            return str(error)

        except Exception:
            return "Unable to analyze PDF. Please upload a valid PDF."

        finally:
            if filepath and os.path.exists(filepath):
                os.remove(filepath)

    return render_template("resume_checker.html")


# Job Description Matching
@app.route("/job-matching", methods=["GET", "POST"])
@login_required
def job_matching():

    if request.method == "POST":
        filepath = None

        try:
            file = request.files.get("resume")
            job_description = request.form.get("job_description", "")

            if not job_description.strip():
                return "Please enter job description."

            filepath, original_filename = save_pdf(file)

            reader = PdfReader(filepath)

            if reader.is_encrypted:
                return "Password-protected PDFs are not supported."

            resume_text = ""

            for page in reader.pages:
                resume_text += page.extract_text() or ""

            if not resume_text.strip():
                return "No readable text found in PDF."

            resume_skills = detect_skills(resume_text)
            job_skills = detect_skills(job_description)

            matching_skills = [
                skill for skill in job_skills
                if skill in resume_skills
            ]

            missing_skills = [
                skill for skill in job_skills
                if skill not in resume_skills
            ]

            if job_skills:
                match_score = round(
                    (len(matching_skills) / len(job_skills)) * 100
                )
            else:
                match_score = 0

            suggestions = [
                f"Add {skill} to your resume only if you genuinely know it."
                for skill in missing_skills
            ]

            if not job_skills:
                suggestions.append(
                    "No skills from the current demo database were detected."
                )

            if not suggestions:
                suggestions.append(
                    "All detected job skills are present in your resume."
                )

            return render_template(
                "job_match_result.html",
                match_score=match_score,
                matching_skills=matching_skills,
                missing_skills=missing_skills,
                job_skills=job_skills,
                suggestions=suggestions
            )

        except ValueError as error:
            return str(error)

        except Exception:
            return "Unable to analyze PDF. Please upload a valid PDF."

        finally:
            if filepath and os.path.exists(filepath):
                os.remove(filepath)

    return render_template("job_match.html")


# Email Scam Detector
@app.route("/email-checker", methods=["GET", "POST"])
@login_required
def email_checker():

    if request.method == "POST":

        sender_email = request.form.get("sender_email", "").strip()
        email_subject = request.form.get("email_subject", "").strip()
        email_message = request.form.get("email_message", "").strip()

        if not sender_email or not email_message:
            return "Please enter sender email and message."

        email_text = (
            sender_email + " " +
            email_subject + " " +
            email_message
        ).lower()

        warnings = []
        message_flags = []

        payment_words = [
            "registration fee", "security deposit",
            "processing fee", "training fee",
            "refundable fee", "job offer fee",
            "pay now", "payment required"
        ]

        if any(word in email_text for word in payment_words):
            warnings.append(
                "The email mentions a possible job-related payment."
            )
            message_flags.append("Payment request detected")

        sensitive_words = [
            "share otp", "send otp", "password",
            "bank details", "card details", "account number"
        ]

        if any(word in email_text for word in sensitive_words):
            warnings.append(
                "The email may be asking for sensitive personal or banking information."
            )
            message_flags.append("Sensitive information request detected")

        urgency_words = [
            "urgent", "immediately", "limited seats",
            "act now", "last chance"
        ]

        if any(word in email_text for word in urgency_words):
            warnings.append(
                "Urgent language may be pressuring you to respond quickly."
            )

        promise_words = [
            "guaranteed job", "no interview",
            "100% selection", "instant joining",
            "guaranteed placement"
        ]

        if any(word in email_text for word in promise_words):
            warnings.append(
                "The email contains unusually strong job or selection promises."
            )

        links_found = re.findall(
            r'https?://[^\s]+|www\.[^\s]+',
            email_message,
            re.IGNORECASE
        )

        if links_found:
            warnings.append(
                "The email contains external links. Verify the website before opening."
            )

        risk_score = min(len(warnings) * 20, 100)

        if risk_score >= 60:
            risk_level = "High Risk"
        elif risk_score >= 20:
            risk_level = "Medium Risk"
        else:
            risk_level = "Low Risk"

        if not warnings:
            warnings.append(
                "No major warning signs were detected by this basic checker."
            )

        return render_template(
            "email_result.html",
            sender_email=sender_email,
            email_subject=email_subject,
            risk_score=risk_score,
            risk_level=risk_level,
            warnings=warnings,
            links_found=links_found,
            message_flags=message_flags
        )

    return render_template("email_checker.html")


# Company Verification
@app.route("/company-checker", methods=["GET", "POST"])
@login_required
def company_checker():

    if request.method == "POST":

        company_name = request.form.get("company_name", "").strip()
        website_url = request.form.get("website_url", "").strip()
        company_email = request.form.get("company_email", "").strip()

        warnings = []
        website_domain = ""
        email_domain = ""

        if website_url:
            try:
                check_url = website_url

                if not check_url.startswith(("http://", "https://")):
                    check_url = "https://" + check_url

                parsed_url = urlparse(check_url)
                website_domain = (parsed_url.hostname or "").lower()

                if not website_domain or "." not in website_domain:
                    warnings.append("Website URL format appears invalid.")
                elif parsed_url.scheme != "https":
                    warnings.append("Website does not use HTTPS.")

            except Exception:
                warnings.append("Unable to read website URL.")
        else:
            warnings.append("Company website was not provided.")

        if company_email and "@" in company_email:
            email_domain = company_email.split("@")[-1].lower()
        elif company_email:
            warnings.append("Email address format appears invalid.")
        else:
            warnings.append("Company email was not provided.")

        if website_domain and email_domain:
            if (
                website_domain == email_domain
                or website_domain.endswith("." + email_domain)
                or email_domain.endswith("." + website_domain)
            ):
                domain_status = "Domains Match"
            else:
                domain_status = "Domains Do Not Match"
                warnings.append(
                    "Company email domain and website domain do not match."
                )
        else:
            domain_status = "Unable to Compare Domains"

        if not warnings:
            warnings.append(
                "No basic format or domain mismatch warnings detected."
            )

        return render_template(
            "company_result.html",
            company_name=company_name,
            website_url=website_url,
            company_email=company_email,
            website_domain=website_domain,
            email_domain=email_domain,
            domain_status=domain_status,
            warnings=warnings
        )

    return render_template("company_checker.html")


# Job Fraud Detector
@app.route("/job-fraud-detector", methods=["GET", "POST"])
@login_required
def job_fraud_detector():

    if request.method == "POST":

        company_name = request.form.get("company_name", "").strip()
        job_title = request.form.get("job_title", "").strip()
        job_description = request.form.get("job_description", "").strip()

        if not company_name or not job_title or not job_description:
            return "Please fill in all fields."

        text = job_description.lower()

        warning_keywords = {
            "Registration Fee": [
                "registration fee", "pay registration",
                "processing fee", "joining fee", "security deposit"
            ],
            "No Interview Required": [
                "no interview", "without interview", "direct selection"
            ],
            "Unrealistic Job Promises": [
                "guaranteed job", "earn money instantly",
                "high salary without experience", "100% job guarantee"
            ],
            "Sensitive Information Request": [
                "share otp", "send password",
                "bank details", "credit card details"
            ],
            "Urgency or Pressure": [
                "immediately", "limited seats",
                "urgent payment", "pay today"
            ]
        }

        warnings = []

        for category, keywords in warning_keywords.items():
            if any(keyword in text for keyword in keywords):
                warnings.append(category)

        risk_score = min(len(warnings) * 20, 100)

        if risk_score >= 60:
            risk_level = "High Risk"
        elif risk_score >= 20:
            risk_level = "Medium Risk"
        else:
            risk_level = "Low Risk"

        if not warnings:
            warnings.append(
                "No major warning signs were detected by this basic checker."
            )

        return render_template(
            "job_fraud_result.html",
            company_name=company_name,
            job_title=job_title,
            risk_score=risk_score,
            risk_level=risk_level,
            warnings=warnings
        )

    return render_template("job_fraud_checker.html")


# Offer Letter Checker
@app.route("/offer-letter-checker", methods=["GET", "POST"])
@login_required
def offer_letter_checker():

    if request.method == "POST":
        filepath = None

        try:
            file = request.files.get("offer_letter")
            filepath, original_filename = save_pdf(file)

            reader = PdfReader(filepath)

            if reader.is_encrypted:
                return "Password-protected PDFs are not supported."

            offer_text = ""

            for page in reader.pages:
                offer_text += page.extract_text() or ""

            if not offer_text.strip():
                return "No readable text found in this PDF."

            text = offer_text.lower()

            warning_keywords = {
                "Payment or Registration Fee": [
                    "registration fee", "processing fee",
                    "joining fee", "security deposit", "training fee"
                ],
                "Unrealistic Job Promises": [
                    "guaranteed job", "100% placement",
                    "guaranteed selection", "no interview"
                ],
                "Urgency or Pressure": [
                    "pay immediately", "urgent payment",
                    "limited seats", "pay today"
                ],
                "Sensitive Information Request": [
                    "share otp", "send password",
                    "bank details", "credit card details"
                ],
                "Unusual Salary Promises": [
                    "earn money instantly",
                    "high salary without experience", "easy money"
                ]
            }

            warnings = []

            for category, keywords in warning_keywords.items():
                if any(keyword in text for keyword in keywords):
                    warnings.append(category)

            risk_score = min(len(warnings) * 20, 100)

            if risk_score >= 60:
                risk_level = "High Risk"
            elif risk_score >= 20:
                risk_level = "Medium Risk"
            else:
                risk_level = "Low Risk"

            if not warnings:
                warnings.append(
                    "No major warning signs were detected by this basic checker."
                )

            return render_template(
                "offer_letter_result.html",
                file_name=original_filename,
                risk_score=risk_score,
                risk_level=risk_level,
                warnings=warnings
            )

        except ValueError as error:
            return str(error)

        except Exception:
            return "Unable to analyze PDF. Please upload a valid PDF."

        finally:
            if filepath and os.path.exists(filepath):
                os.remove(filepath)

    return render_template("offer_letter_checker.html")


# ---------------- ERROR HANDLING ----------------

@app.errorhandler(413)
def file_too_large(error):
    return render_template(
        "error.html",
        error_code=413,
        error_message="File Too Large. Maximum allowed size is 5 MB."
    ), 413


@app.errorhandler(404)
def page_not_found(error):
    return render_template(
        "error.html",
        error_code=404,
        error_message="Page Not Found"
    ), 404


@app.errorhandler(500)
def internal_server_error(error):
    return render_template(
        "error.html",
        error_code=500,
        error_message="Something went wrong. Please try again later."
    ), 500


# Run Application
if __name__ == "__main__":
    app.run(debug=False)
