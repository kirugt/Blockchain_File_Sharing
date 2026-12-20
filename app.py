import os
import uuid
import base64
import sqlite3
import requests
import smtplib
import secrets
import hashlib
import hmac

from email.message import EmailMessage
from datetime import timedelta

from pathlib import Path
from io import BytesIO
from datetime import datetime, timezone

from dotenv import load_dotenv

from blockchain_service import (
    register_file_on_chain,
    grant_access_on_chain,
    revoke_access_on_chain,
    check_access_on_chain
)

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, send_file
)
from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from anomaly_detection import detect_anomalies
from intrusion_detection import (
    detect_intrusions,
    save_security_alerts,
    load_security_alerts
)

from zoneinfo import ZoneInfo


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

PROJECT_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_DIR / ".env")

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY")
csrf = CSRFProtect(app)
# Flask session security
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,  # Local HTTP development
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30)
)

# Gmail SMTP configuration
MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
MAIL_PORT = int(os.environ.get("MAIL_PORT", "587"))
MAIL_USERNAME = os.environ.get("MAIL_USERNAME")
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD")
MAIL_DEFAULT_SENDER = os.environ.get(
    "MAIL_DEFAULT_SENDER",
    MAIL_USERNAME
)

if not app.secret_key:
    raise RuntimeError("Set SECRET_KEY in your .env file")

DATABASE = str(PROJECT_DIR / "users.db")
UPLOAD_FOLDER = str(PROJECT_DIR / "encrypted_uploads")
MAX_FILE_SIZE = 100 * 1024 * 1024

IPFS_API_URL = os.environ.get(
    "IPFS_API_URL",
    "http://127.0.0.1:5001"
).rstrip("/")

# Allow 100 MB file plus a little multipart form overhead
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE + (1024 * 1024)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response

# ==========================================
# SEND GMAIL OTP
# ==========================================

def send_otp_email(receiver_email, otp, purpose):

    if not MAIL_USERNAME or not MAIL_PASSWORD:
        raise RuntimeError("Gmail SMTP credentials are missing.")

    message = EmailMessage()

    message["Subject"] = f"SecureVault - {purpose} Verification"
    message["From"] = MAIL_DEFAULT_SENDER
    message["To"] = receiver_email

    message.set_content(f"""
Hello,

Your SecureVault verification code is:

{otp}

This code expires in 5 minutes.

If you did not request this verification, please ignore this email.

Do not share this code with anyone.

Regards,
SecureVault Team
""")

    with smtplib.SMTP(MAIL_SERVER, MAIL_PORT, timeout=30) as server:

        server.starttls()

        server.login(
            MAIL_USERNAME,
            MAIL_PASSWORD
        )

        server.send_message(message)

    return True


# ==========================================
# ENCRYPTION KEY
# ==========================================

def get_encryption_key():

    encoded_key = os.environ.get("FILE_ENCRYPTION_KEY")

    if not encoded_key:
        raise RuntimeError("FILE_ENCRYPTION_KEY is missing")

    try:
        key = base64.b64decode(encoded_key, validate=True)
    except Exception as exc:
        raise RuntimeError("Invalid encryption key") from exc

    if len(key) != 32:
        raise RuntimeError("AES-256 requires exactly 32 key bytes")

    return key


# ==========================================
# IPFS FUNCTIONS
# ==========================================

def ipfs_upload(encrypted_data, filename):

    response = requests.post(
        f"{IPFS_API_URL}/api/v0/add",
        params={"pin": "true", "cid-version": "1"},
        files={
            "file": (
                filename,
                BytesIO(encrypted_data),
                "application/octet-stream"
            )
        },
        timeout=120
    )

    response.raise_for_status()

    cid = response.json().get("Hash")

    if not cid:
        raise RuntimeError("IPFS did not return a CID")

    return cid


def ipfs_download(cid):

    response = requests.post(
        f"{IPFS_API_URL}/api/v0/cat",
        params={"arg": cid},
        timeout=120
    )

    response.raise_for_status()

    return response.content


def ipfs_unpin(cid):

    try:
        response = requests.post(
            f"{IPFS_API_URL}/api/v0/pin/rm",
            params={"arg": cid},
            timeout=30
        )

        response.raise_for_status()
        return True

    except requests.RequestException:
        app.logger.exception("Could not unpin IPFS file")
        return False


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_db():

    conn = sqlite3.connect(DATABASE)
    conn.execute("PRAGMA foreign_keys = ON")

    return conn
# ==========================================
# USER ACTIVITY LOGGER
# ==========================================

def log_activity(user_id, action, file_id=None, status="success"):

    conn = get_db()

    try:

        conn.execute("""
            INSERT INTO activity_logs
            (user_id, action, file_id, timestamp, status)
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            action,
            file_id,
            datetime.now(timezone.utc).isoformat(),
            status
        ))

        conn.commit()

    except Exception:

        app.logger.exception("Activity logging failed")

    finally:
        conn.close()

# ==========================================
# OTP HELPER FUNCTIONS
# ==========================================

def generate_otp():

    return f"{secrets.randbelow(1000000):06d}"


def hash_otp(otp):

    return hmac.new(
        app.secret_key.encode("utf-8"),
        otp.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def create_otp_challenge(
    email,
    purpose,
    user_id=None,
    full_name=None,
    password_hash=None
):

    otp = generate_otp()

    now = datetime.now(timezone.utc)

    expires_at = now + timedelta(minutes=5)

    resend_after = now + timedelta(seconds=60)

    conn = get_db()

    try:

        # Invalidate previous OTP for this email and purpose

        conn.execute("""
            DELETE FROM otp_verifications
            WHERE email = ? AND purpose = ?
        """, (email, purpose))

        cursor = conn.execute("""
            INSERT INTO otp_verifications (
                email,
                user_id,
                full_name,
                password_hash,
                purpose,
                otp_hash,
                expires_at,
                attempts,
                resend_after,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """, (
            email,
            user_id,
            full_name,
            password_hash,
            purpose,
            hash_otp(otp),
            expires_at.isoformat(),
            resend_after.isoformat(),
            now.isoformat()
        ))

        conn.commit()

        challenge_id = cursor.lastrowid

    finally:
        conn.close()

    try:

        send_otp_email(
            email,
            otp,
            purpose.replace("_", " ").title()
        )

    except Exception:

        conn = get_db()

        try:
            conn.execute("""
                DELETE FROM otp_verifications
                WHERE id = ?
            """, (challenge_id,))

            conn.commit()

        finally:
            conn.close()

        raise

    return challenge_id


def verify_otp(challenge_id, entered_otp, expected_purpose):

    conn = get_db()

    try:

        record = conn.execute("""
            SELECT
                id,
                email,
                user_id,
                full_name,
                password_hash,
                otp_hash,
                expires_at,
                attempts
            FROM otp_verifications
            WHERE id = ? AND purpose = ?
        """, (
            challenge_id,
            expected_purpose
        )).fetchone()

        if not record:
            return None, "OTP request not found. Please try again."

        (
            record_id,
            email,
            user_id,
            full_name,
            password_hash,
            stored_hash,
            expires_at,
            attempts
        ) = record

        if attempts >= 5:

            conn.execute("""
                DELETE FROM otp_verifications
                WHERE id = ?
            """, (record_id,))

            conn.commit()

            return None, "Too many incorrect attempts. Request a new OTP."

        expiry_time = datetime.fromisoformat(expires_at)

        if datetime.now(timezone.utc) >= expiry_time:

            conn.execute("""
                DELETE FROM otp_verifications
                WHERE id = ?
            """, (record_id,))

            conn.commit()

            return None, "OTP expired. Request a new OTP."

        entered_otp = entered_otp.strip()

        if not entered_otp.isdigit() or len(entered_otp) != 6:

            conn.execute("""
                UPDATE otp_verifications
                SET attempts = attempts + 1
                WHERE id = ?
            """, (record_id,))

            conn.commit()

            return None, "Invalid OTP."

        if not hmac.compare_digest(
            stored_hash,
            hash_otp(entered_otp)
        ):

            conn.execute("""
                UPDATE otp_verifications
                SET attempts = attempts + 1
                WHERE id = ?
            """, (record_id,))

            conn.commit()

            return None, "Incorrect OTP."

        result = {
            "email": email,
            "user_id": user_id,
            "full_name": full_name,
            "password_hash": password_hash
        }

        conn.execute("""
            DELETE FROM otp_verifications
            WHERE id = ?
        """, (record_id,))

        conn.commit()

        return result, None

    finally:
        conn.close()

def resend_otp_challenge(challenge_id, expected_purpose):
    conn = get_db()

    try:
        challenge = conn.execute("""
            SELECT email, resend_after
            FROM otp_verifications
            WHERE id = ? AND purpose = ?
        """, (challenge_id, expected_purpose)).fetchone()

        if not challenge:
            return False, "Verification session not found."

        email, resend_after = challenge

        now = datetime.now(timezone.utc)
        allowed_time = datetime.fromisoformat(resend_after)

        if now < allowed_time:
            remaining = int((allowed_time - now).total_seconds()) + 1
            return False, f"Please wait {remaining} seconds before requesting another OTP."

        new_otp = generate_otp()
        new_expiry = now + timedelta(minutes=5)
        new_resend_time = now + timedelta(seconds=60)

        send_otp_email(
            email,
            new_otp,
            expected_purpose.replace("_", " ").title()
        )

        conn.execute("""
            UPDATE otp_verifications
            SET otp_hash = ?,
                expires_at = ?,
                attempts = 0,
                resend_after = ?,
                created_at = ?
            WHERE id = ?
        """, (
            hash_otp(new_otp),
            new_expiry.isoformat(),
            new_resend_time.isoformat(),
            now.isoformat(),
            challenge_id
        ))

        conn.commit()
        return True, "A new OTP has been sent to your Gmail."

    except Exception:
        conn.rollback()
        return False, "Unable to send OTP. Please try again later."

    finally:
        conn.close()
# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def init_db():

    conn = get_db()

    try:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                original_name TEXT NOT NULL,
                storage_name TEXT NOT NULL UNIQUE,
                uploaded_at TEXT NOT NULL,
                ipfs_cid TEXT,
                blockchain_file_id INTEGER,
                blockchain_tx_hash TEXT,
                blockchain_owner_address TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS file_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL,
                owner_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                shared_at TEXT NOT NULL,
                share_password_hash TEXT,
                UNIQUE(file_id, recipient_id),
                FOREIGN KEY(file_id) REFERENCES files(id),
                FOREIGN KEY(owner_id) REFERENCES users(id),
                FOREIGN KEY(recipient_id) REFERENCES users(id)
            )
        """)
        # Activity logs for machine learning

        conn.execute("""
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                file_id INTEGER,
                status TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        # OTP verification records

        conn.execute("""
            CREATE TABLE IF NOT EXISTS otp_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                user_id INTEGER,
                full_name TEXT,
                password_hash TEXT,
                purpose TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                resend_after TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        # Add missing columns without deleting existing data.

        user_columns = [
            row[1] for row in conn.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        ]

        if "blockchain_address" not in user_columns:
            conn.execute("""
                ALTER TABLE users
                ADD COLUMN blockchain_address TEXT
            """)

        file_columns = [
            row[1] for row in conn.execute(
                "PRAGMA table_info(files)"
            ).fetchall()
        ]

        migrations = {
            "ipfs_cid": "TEXT",
            "blockchain_file_id": "INTEGER",
            "blockchain_tx_hash": "TEXT",
            "blockchain_owner_address": "TEXT"
        }

        for column, column_type in migrations.items():
            if column not in file_columns:
                conn.execute(
                    f"ALTER TABLE files ADD COLUMN {column} {column_type}"
                )

        share_columns = [
            row[1] for row in conn.execute(
                "PRAGMA table_info(file_shares)"
            ).fetchall()
        ]

        if "share_password_hash" not in share_columns:
            conn.execute("""
                ALTER TABLE file_shares
                ADD COLUMN share_password_hash TEXT
            """)

        conn.commit()

        print("Database initialized successfully!")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ==========================================
# LOGIN PAGE
# ==========================================

@app.route('/')
def login():

    return render_template('login.html')


# ==========================================
# USER REGISTRATION WITH GMAIL OTP
# ==========================================

@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        full_name = request.form.get(
            'full_name', ''
        ).strip()

        email = request.form.get(
            'email', ''
        ).strip().lower()

        password = request.form.get('password', '')

        confirm_password = request.form.get(
            'confirm_password', ''
        )

        if not full_name or not email or not password or not confirm_password:
            flash("Please fill all required fields.")
            return render_template(
                'register.html',
                full_name=full_name,
                email=email
            )

        if password != confirm_password:
            flash("Passwords do not match.")
            return render_template(
                'register.html',
                full_name=full_name,
                email=email
            )

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return render_template(
                'register.html',
                full_name=full_name,
                email=email
            )

        conn = get_db()

        try:
            existing_user = conn.execute("""
                SELECT id FROM users WHERE email = ?
            """, (email,)).fetchone()

        finally:
            conn.close()

        if existing_user:
            flash("This email is already registered.")
            return render_template(
                'register.html',
                full_name=full_name,
                email=email
            )

        hashed_password = generate_password_hash(password)

        try:

            challenge_id = create_otp_challenge(
                email=email,
                purpose="registration",
                full_name=full_name,
                password_hash=hashed_password
            )

            session.clear()
            session['registration_challenge_id'] = challenge_id

            flash("A verification code has been sent to your Gmail.")

            return redirect(url_for('verify_registration'))

        except Exception:

            app.logger.exception("Registration OTP email failed")

            flash("Unable to send verification email. Please check your Gmail configuration.")

    return render_template('register.html')


# ==========================================
# VERIFY REGISTRATION OTP
# ==========================================

@app.route('/verify-registration', methods=['GET', 'POST'])
def verify_registration():

    challenge_id = session.get('registration_challenge_id')

    if not challenge_id:
        flash("Please register again to request a verification code.")
        return redirect(url_for('register'))

    if request.method == 'POST':

        entered_otp = request.form.get('otp', '')

        result, error = verify_otp(
            challenge_id,
            entered_otp,
            "registration"
        )

        if error:
            flash(error)
            return render_template('verify_registration.html')

        conn = get_db()

        try:

            conn.execute("""
                INSERT INTO users
                (full_name, email, password)
                VALUES (?, ?, ?)
            """, (
                result['full_name'],
                result['email'],
                result['password_hash']
            ))

            conn.commit()

        except sqlite3.IntegrityError:

            conn.rollback()
            flash("This email is already registered.")
            session.pop('registration_challenge_id', None)

            return redirect(url_for('login'))

        finally:
            conn.close()

        session.pop('registration_challenge_id', None)

        flash("Email verified and registration successful! Please login.")

        return redirect(url_for('login'))

    return render_template('verify_registration.html')


# ==========================================
# USER LOGIN WITH GMAIL OTP
# ==========================================

@app.route('/login', methods=['GET', 'POST'])
def user_login():

    if request.method == 'POST':

        email = request.form.get(
            'email', ''
        ).strip().lower()

        password = request.form.get('password', '')

        conn = get_db()

        try:
            user = conn.execute("""
                SELECT id, full_name, email, password
                FROM users
                WHERE email = ?
            """, (email,)).fetchone()

        finally:
            conn.close()

        if not user or not check_password_hash(user[3], password):

            log_activity(
                user[0] if user else None,
                "login",
                status="failed"
            )

            flash("Invalid email or password.")
            return render_template('login.html')

        # Password is correct. Send a fresh OTP.
        session.clear()

        try:

            challenge_id = create_otp_challenge(
                email=user[2],
                purpose="login",
                user_id=user[0]
            )

            session['login_challenge_id'] = challenge_id

            flash("A login verification code has been sent to your Gmail.")

            return redirect(url_for('verify_login'))

        except Exception:

            app.logger.exception("Login OTP email failed")

            flash("Unable to send login verification email. Please try again.")

            return render_template('login.html')

    return render_template('login.html')


# ==========================================
# VERIFY LOGIN OTP
# ==========================================

@app.route('/verify-login', methods=['GET', 'POST'])
def verify_login():

    challenge_id = session.get('login_challenge_id')

    if not challenge_id:
        flash("Please login again to request a new verification code.")
        return redirect(url_for('login'))

    if request.method == 'POST':

        entered_otp = request.form.get('otp', '')

        result, error = verify_otp(
            challenge_id,
            entered_otp,
            "login"
        )

        if error:
            flash(error)
            return render_template('verify_login.html')

        conn = get_db()

        try:
            user = conn.execute("""
                SELECT id, full_name
                FROM users
                WHERE id = ? AND email = ?
            """, (
                result['user_id'],
                result['email']
            )).fetchone()

        finally:
            conn.close()

        if not user:
            session.clear()
            flash("User account not found. Please login again.")
            return redirect(url_for('login'))

        # Only now is the user authenticated.
        user_id = user[0]
        user_name = user[1]

        session.clear()
        session.permanent = True
        session["user_id"] = user_id
        session["user_name"] = user_name

        log_activity(
            user_id,
            "login",
            status="success"
        )

        return redirect(url_for('dashboard'))

    return render_template('verify_login.html')
# ==========================================
# DASHBOARD
# ==========================================

@app.route('/dashboard')
def dashboard():

    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']

    conn = get_db()

    try:

        # Get files uploaded by the logged-in user

        files = conn.execute("""
            SELECT id, original_name, uploaded_at
            FROM files
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

        # Get files shared with the logged-in user

        shared_files = conn.execute("""
            SELECT
                files.id,
                files.original_name,
                files.uploaded_at,
                users.full_name,
                file_shares.shared_at

            FROM file_shares

            JOIN files
                ON file_shares.file_id = files.id

            JOIN users
                ON file_shares.owner_id = users.id

            WHERE file_shares.recipient_id = ?
              AND file_shares.owner_id = files.user_id

            ORDER BY file_shares.id DESC

        """, (user_id,)).fetchall()

        # Get actual recipients for each uploaded file

        shared_recipients = conn.execute("""
            SELECT
                file_shares.file_id,
                users.id,
                users.full_name

            FROM file_shares

            JOIN users
                ON file_shares.recipient_id = users.id

            JOIN files
                ON file_shares.file_id = files.id

            WHERE files.user_id = ?
              AND file_shares.owner_id = ?

            ORDER BY file_shares.id DESC

        """, (user_id, user_id)).fetchall()

    finally:
        conn.close()

    return render_template(
        'dashboard.html',
        user_name=session['user_name'],
        files=files,
        shared_files=shared_files,
        shared_recipients=shared_recipients
    )
# ==========================================
# INTRUSION DETECTION DASHBOARD
# ==========================================

@app.route('/intrusions')
def intrusion_dashboard():

    if 'user_id' not in session:
        return redirect(url_for('login'))

    # Detect current suspicious activities
    alerts = detect_intrusions()

    # Save newly detected alerts
    save_security_alerts(alerts)

    # Load saved alerts for the logged-in user
    user_alerts = load_security_alerts(
        session["user_id"]
    )

    # Calculate alert statistics
    total_alerts = len(user_alerts)

    login_alerts = sum(
        1 for alert in user_alerts
        if alert["action"] == "login"
    )

    download_alerts = sum(
        1 for alert in user_alerts
        if alert["action"] == "download"
    )

    return render_template(
        'intrusions.html',
        alerts=user_alerts,
        total_alerts=total_alerts,
        login_alerts=login_alerts,
        download_alerts=download_alerts
    )
# ==========================================
# ENCRYPT AND UPLOAD FILE TO IPFS + BLOCKCHAIN
# WITH ACTIVITY LOGGING
# ==========================================

@app.route('/upload', methods=['POST'])
def upload_file():

    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']

    if 'file' not in request.files:
        log_activity(user_id, "upload", status="failed")
        flash("Please select a file.")
        return redirect(url_for('dashboard'))

    uploaded_file = request.files['file']

    if not uploaded_file.filename:
        log_activity(user_id, "upload", status="failed")
        flash("No file selected.")
        return redirect(url_for('dashboard'))

    original_name = secure_filename(uploaded_file.filename)

    if not original_name:
        log_activity(user_id, "upload", status="failed")
        flash("Invalid filename.")
        return redirect(url_for('dashboard'))

    file_data = uploaded_file.read(MAX_FILE_SIZE + 1)

    if not file_data:
        log_activity(user_id, "upload", status="failed")
        flash("The selected file is empty.")
        return redirect(url_for('dashboard'))

    if len(file_data) > MAX_FILE_SIZE:
        log_activity(user_id, "upload", status="failed")
        flash("File exceeds the 100 MB limit.")
        return redirect(url_for('dashboard'))

    storage_path = None
    ipfs_cid = None
    conn = None
    database_file_id = None

    try:

        # STEP 1: AES-256-GCM ENCRYPTION

        key = get_encryption_key()
        aes = AESGCM(key)

        nonce = os.urandom(12)
        aad = str(user_id).encode('utf-8')

        encrypted_data = aes.encrypt(
            nonce,
            file_data,
            aad
        )

        stored_data = nonce + encrypted_data

        # STEP 2: UPLOAD ENCRYPTED FILE TO IPFS

        ipfs_cid = ipfs_upload(
            stored_data,
            f"{original_name}.enc"
        )

        # STEP 3: SAVE LOCAL BACKUP

        storage_name = str(uuid.uuid4()) + ".enc"

        storage_path = os.path.join(
            UPLOAD_FOLDER,
            storage_name
        )

        with open(storage_path, "xb") as encrypted_file:
            encrypted_file.write(stored_data)

        # STEP 4: SAVE METADATA IN SQLITE

        conn = get_db()

        cursor = conn.execute("""
            INSERT INTO files
            (
                user_id,
                original_name,
                storage_name,
                uploaded_at,
                ipfs_cid
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            original_name,
            storage_name,
            datetime.now(timezone.utc).isoformat(),
            ipfs_cid
        ))

        conn.commit()

        database_file_id = cursor.lastrowid

        # STEP 5: REGISTER CID ON BLOCKCHAIN

        try:

            blockchain_result = register_file_on_chain(ipfs_cid)

            conn.execute("""
                UPDATE files
                SET
                    blockchain_file_id = ?,
                    blockchain_tx_hash = ?,
                    blockchain_owner_address = ?
                WHERE id = ?
            """, (
                blockchain_result["file_id"],
                blockchain_result["tx_hash"],
                blockchain_result["owner_address"],
                database_file_id
            ))

            conn.commit()

            # Record successful upload
            log_activity(
                user_id,
                "upload",
                file_id=database_file_id,
                status="success"
            )

            flash(
                "File encrypted, uploaded to IPFS "
                "and registered on blockchain successfully!"
            )

        except Exception:

            conn.rollback()

            app.logger.exception(
                "Blockchain registration failed"
            )

            # File is saved, but blockchain registration is pending
            log_activity(
                user_id,
                "upload",
                file_id=database_file_id,
                status="pending"
            )

            flash(
                "File uploaded to IPFS successfully, "
                "but blockchain registration is pending."
            )

    except Exception:

        if conn is not None:
            conn.rollback()

        app.logger.exception("File upload failed")

        if storage_path and os.path.exists(storage_path):
            try:
                os.remove(storage_path)
            except OSError:
                app.logger.exception("Could not remove local backup")

        if ipfs_cid:
            ipfs_unpin(ipfs_cid)

        # Record failed upload
        log_activity(
            user_id,
            "upload",
            file_id=database_file_id,
            status="failed"
        )

        flash(
            "Upload failed. Check IPFS daemon and try again."
        )

    finally:

        if conn is not None:
            conn.close()

    return redirect(url_for('dashboard'))

# ==========================================
# SHARE FILE WITH ANOTHER USER
# WITH ACTIVITY LOGGING
# ==========================================

@app.route('/share/<int:file_id>', methods=['POST'])
def share_file(file_id):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    owner_id = session['user_id']

    recipient_email = request.form.get(
        'recipient_email', ''
    ).strip().lower()

    share_password = request.form.get(
        'share_password', ''
    )

    if not recipient_email or not share_password:
        log_activity(
            owner_id, "share", file_id, "failed"
        )
        flash("Recipient email and sharing password are required.")
        return redirect(url_for('dashboard'))

    if len(share_password) < 8:
        log_activity(
            owner_id, "share", file_id, "failed"
        )
        flash("Sharing password must be at least 8 characters.")
        return redirect(url_for('dashboard'))

    password_hash = generate_password_hash(share_password)

    conn = get_db()
    blockchain_granted = False
    blockchain_file_id = None
    recipient_address = None

    try:

        file_record = conn.execute("""
            SELECT blockchain_file_id
            FROM files
            WHERE id = ? AND user_id = ?
        """, (file_id, owner_id)).fetchone()

        if not file_record:
            log_activity(
                owner_id, "share", file_id, "failed"
            )
            flash("You cannot share this file.")
            return redirect(url_for('dashboard'))

        blockchain_file_id = file_record[0]

        if blockchain_file_id is None:
            log_activity(
                owner_id, "share", file_id, "failed"
            )
            flash("This file has not been registered on blockchain.")
            return redirect(url_for('dashboard'))

        recipient = conn.execute("""
            SELECT id, blockchain_address
            FROM users
            WHERE email = ?
        """, (recipient_email,)).fetchone()

        if not recipient:
            log_activity(
                owner_id, "share", file_id, "failed"
            )
            flash("Recipient is not registered.")
            return redirect(url_for('dashboard'))

        recipient_id = recipient[0]
        recipient_address = recipient[1]

        if recipient_id == owner_id:
            log_activity(
                owner_id, "share", file_id, "failed"
            )
            flash("You cannot share a file with yourself.")
            return redirect(url_for('dashboard'))

        if not recipient_address:
            log_activity(
                owner_id, "share", file_id, "failed"
            )
            flash("Recipient does not have a blockchain address configured.")
            return redirect(url_for('dashboard'))

        # STEP 1: GRANT PERMISSION ON BLOCKCHAIN

        grant_access_on_chain(
            blockchain_file_id,
            recipient_address
        )

        blockchain_granted = True

        # STEP 2: SAVE SHARING RECORD IN SQLITE

        conn.execute("""
            INSERT INTO file_shares
            (
                file_id,
                owner_id,
                recipient_id,
                shared_at,
                share_password_hash
            )
            VALUES (?, ?, ?, ?, ?)

            ON CONFLICT(file_id, recipient_id)
            DO UPDATE SET
                share_password_hash = excluded.share_password_hash,
                shared_at = excluded.shared_at
        """, (
            file_id,
            owner_id,
            recipient_id,
            datetime.now(timezone.utc).isoformat(),
            password_hash
        ))

        conn.commit()

        # STEP 3: RECORD SUCCESSFUL SHARING

        log_activity(
            owner_id,
            "share",
            file_id=file_id,
            status="success"
        )

        flash(
            "File shared successfully! "
            "Blockchain permission granted."
        )

    except Exception:

        conn.rollback()

        # Undo blockchain permission if SQLite saving failed

        if blockchain_granted and recipient_address:
            try:
                revoke_access_on_chain(
                    blockchain_file_id,
                    recipient_address
                )
            except Exception:
                app.logger.exception(
                    "Could not undo blockchain permission"
                )

        app.logger.exception("File sharing failed")

        log_activity(
            owner_id,
            "share",
            file_id=file_id,
            status="failed"
        )

        flash("Unable to share file. Please try again.")

    finally:
        conn.close()

    return redirect(url_for('dashboard'))

# ==========================================
# REVOKE FILE ACCESS WITH ACTIVITY LOGGING
# ==========================================

@app.route(
    '/revoke/<int:file_id>/<int:recipient_id>',
    methods=['POST']
)
def revoke_file_access(file_id, recipient_id):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    owner_id = session['user_id']

    conn = get_db()

    try:

        record = conn.execute("""
            SELECT
                files.blockchain_file_id,
                users.blockchain_address

            FROM files

            JOIN file_shares
                ON file_shares.file_id = files.id

            JOIN users
                ON users.id = file_shares.recipient_id

            WHERE files.id = ?
              AND files.user_id = ?
              AND file_shares.owner_id = ?
              AND file_shares.recipient_id = ?
        """, (
            file_id,
            owner_id,
            owner_id,
            recipient_id
        )).fetchone()

        if not record:
            log_activity(
                owner_id, "revoke", file_id, "failed"
            )
            flash("Sharing record not found.")
            return redirect(url_for('dashboard'))

        blockchain_file_id, recipient_address = record

        if blockchain_file_id is None or not recipient_address:
            log_activity(
                owner_id, "revoke", file_id, "failed"
            )
            flash("Blockchain information is missing.")
            return redirect(url_for('dashboard'))

        # STEP 1: REVOKE PERMISSION ON BLOCKCHAIN

        revoke_access_on_chain(
            blockchain_file_id,
            recipient_address
        )

        # STEP 2: REMOVE SQLITE SHARING RECORD

        conn.execute("""
            DELETE FROM file_shares
            WHERE file_id = ?
              AND owner_id = ?
              AND recipient_id = ?
        """, (
            file_id,
            owner_id,
            recipient_id
        ))

        conn.commit()

        # STEP 3: RECORD SUCCESSFUL REVOCATION

        log_activity(
            owner_id,
            "revoke",
            file_id=file_id,
            status="success"
        )

        flash("File access revoked successfully.")

    except Exception:

        conn.rollback()

        app.logger.exception("File access revocation failed")

        log_activity(
            owner_id,
            "revoke",
            file_id=file_id,
            status="failed"
        )

        flash("Unable to revoke access. Please try again.")

    finally:
        conn.close()

    return redirect(url_for('dashboard'))

# ==========================================
# AUTHORIZED DOWNLOAD AND DECRYPTION
# WITH ACTIVITY LOGGING
# ==========================================

@app.route('/download/<int:file_id>', methods=['GET', 'POST'])
def download_file(file_id):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']

    conn = get_db()

    try:

        file_record = conn.execute("""
            SELECT
                files.original_name,
                files.storage_name,
                files.user_id,
                files.ipfs_cid,
                files.blockchain_file_id,
                file_shares.share_password_hash,
                users.blockchain_address

            FROM files

            JOIN users
                ON users.id = ?

            LEFT JOIN file_shares
                ON file_shares.file_id = files.id
                AND file_shares.recipient_id = ?
                AND file_shares.owner_id = files.user_id

            WHERE files.id = ?
              AND (
                  files.user_id = ?
                  OR file_shares.id IS NOT NULL
              )
        """, (
            user_id,
            user_id,
            file_id,
            user_id
        )).fetchone()

    finally:
        conn.close()

    if not file_record:
        log_activity(
            user_id, "download", file_id, "failed"
        )
        flash("File not found or access denied.")
        return redirect(url_for('dashboard'))

    (
        original_name,
        storage_name,
        owner_id,
        ipfs_cid,
        blockchain_file_id,
        password_hash,
        user_blockchain_address
    ) = file_record

    is_owner = user_id == owner_id

    # STEP 1: CHECK BLOCKCHAIN ACCESS

    try:

        if blockchain_file_id is None:
            log_activity(
                user_id, "download", file_id, "failed"
            )
            flash("This file is not registered on blockchain.")
            return redirect(url_for('dashboard'))

        if not user_blockchain_address:
            log_activity(
                user_id, "download", file_id, "failed"
            )
            flash("Your blockchain address is not configured.")
            return redirect(url_for('dashboard'))

        has_access = check_access_on_chain(
            blockchain_file_id,
            user_blockchain_address
        )

        if not has_access:
            log_activity(
                user_id, "download", file_id, "failed"
            )
            flash("Blockchain access denied.")
            return redirect(url_for('dashboard'))

    except Exception:

        app.logger.exception(
            "Blockchain access verification failed"
        )

        log_activity(
            user_id, "download", file_id, "failed"
        )

        flash("Unable to verify blockchain permission.")
        return redirect(url_for('dashboard'))

    # STEP 2: VERIFY SHARING PASSWORD

    if not is_owner:

        if not password_hash:
            log_activity(
                user_id, "download", file_id, "failed"
            )
            flash("Ask the owner to share this file again with a password.")
            return redirect(url_for('dashboard'))

        if request.method == 'GET':
            return render_template(
                'download_password.html',
                file_id=file_id,
                original_name=original_name
            )

        entered_password = request.form.get(
            'share_password', ''
        )

        if not entered_password or not check_password_hash(
            password_hash, entered_password
        ):
            log_activity(
                user_id, "download", file_id, "failed"
            )

            flash("Incorrect sharing password.")

            return render_template(
                'download_password.html',
                file_id=file_id,
                original_name=original_name
            )

    # STEP 3: RETRIEVE ENCRYPTED FILE

    try:

        if ipfs_cid:
            stored_data = ipfs_download(ipfs_cid)

        else:

            storage_path = os.path.join(
                UPLOAD_FOLDER,
                storage_name
            )

            with open(storage_path, "rb") as encrypted_file:
                stored_data = encrypted_file.read()

        if len(stored_data) < 28:
            raise ValueError("Invalid encrypted file")

        nonce = stored_data[:12]
        ciphertext = stored_data[12:]

        aes = AESGCM(get_encryption_key())

        aad = str(owner_id).encode('utf-8')

        decrypted_data = aes.decrypt(
            nonce,
            ciphertext,
            aad
        )

        # STEP 4: RECORD SUCCESSFUL DOWNLOAD

        log_activity(
            user_id,
            "download",
            file_id=file_id,
            status="success"
        )

        return send_file(
            BytesIO(decrypted_data),
            as_attachment=True,
            download_name=original_name
        )

    except Exception:

        app.logger.exception(
            "File retrieval or decryption failed"
        )

        log_activity(
            user_id,
            "download",
            file_id=file_id,
            status="failed"
        )

        flash("Unable to retrieve or decrypt the file.")

        return redirect(url_for('dashboard'))

# ==========================================
# DELETE UPLOADED FILE WITH ACTIVITY LOGGING
# ==========================================

@app.route('/delete/<int:file_id>', methods=['POST'])
def delete_file(file_id):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    owner_id = session['user_id']
    conn = get_db()

    local_path = None
    ipfs_cid = None

    try:

        # STEP 1: VERIFY FILE OWNERSHIP

        file_record = conn.execute("""
            SELECT storage_name, ipfs_cid, blockchain_file_id
            FROM files
            WHERE id = ? AND user_id = ?
        """, (file_id, owner_id)).fetchone()

        if not file_record:

            log_activity(
                owner_id, "delete", file_id, "failed"
            )

            flash("File not found or you are not the owner.")
            return redirect(url_for('dashboard'))

        storage_name, ipfs_cid, blockchain_file_id = file_record

        local_path = os.path.join(
            UPLOAD_FOLDER,
            storage_name
        )

        # STEP 2: GET ALL RECIPIENT ADDRESSES

        recipients = conn.execute("""
            SELECT users.blockchain_address
            FROM file_shares
            JOIN users
                ON users.id = file_shares.recipient_id
            WHERE file_shares.file_id = ?
              AND file_shares.owner_id = ?
        """, (file_id, owner_id)).fetchall()

        # STEP 3: REVOKE BLOCKCHAIN PERMISSIONS

        if blockchain_file_id is not None:

            for recipient in recipients:

                recipient_address = recipient[0]

                if not recipient_address:
                    raise RuntimeError(
                        "A recipient blockchain address is missing."
                    )

                revoke_access_on_chain(
                    blockchain_file_id,
                    recipient_address
                )

        # STEP 4: DELETE SHARING RECORDS

        conn.execute("""
            DELETE FROM file_shares
            WHERE file_id = ?
              AND owner_id = ?
        """, (file_id, owner_id))

        # STEP 5: DELETE DATABASE FILE RECORD

        conn.execute("""
            DELETE FROM files
            WHERE id = ? AND user_id = ?
        """, (file_id, owner_id))

        conn.commit()

        # STEP 6: RECORD SUCCESSFUL DELETION

        log_activity(
            owner_id,
            "delete",
            file_id=file_id,
            status="success"
        )

        # STEP 7: REMOVE LOCAL ENCRYPTED BACKUP

        if os.path.exists(local_path):

            try:
                os.remove(local_path)
            except OSError:
                app.logger.exception(
                    "Could not remove local encrypted backup"
                )

        # STEP 8: UNPIN FROM LOCAL IPFS NODE

        if ipfs_cid:

            if ipfs_unpin(ipfs_cid):
                flash(
                    "File deleted successfully. "
                    "Sharing permissions revoked and IPFS unpinned."
                )
            else:
                flash(
                    "File deleted from your dashboard, "
                    "but IPFS unpinning failed."
                )

        else:
            flash("File deleted successfully.")

    except Exception:

        conn.rollback()

        app.logger.exception("File deletion failed")

        log_activity(
            owner_id,
            "delete",
            file_id=file_id,
            status="failed"
        )

        flash(
            "Unable to delete the file. "
            "Please check the blockchain connection."
        )

    finally:
        conn.close()

    return redirect(url_for('dashboard'))
# ==========================================
# ML ANOMALY DETECTION DASHBOARD
# ==========================================

@app.route('/anomalies')
def anomaly_dashboard():

    if 'user_id' not in session:
        return redirect(url_for('login'))

    results, message = detect_anomalies()

    if results is None:
        return render_template(
            'anomalies.html',
            message=message,
            records=[],
            total=0,
            anomaly_count=0,
            normal_count=0
        )

    # Show only the logged-in user's activities
    user_results = results[
        results["user_id"] == session["user_id"]
    ].copy()

    # Convert results into records
    records = user_results.to_dict(orient="records")

    # Convert timestamps to Indian Standard Time (IST)
    for record in records:

        dt = datetime.fromisoformat(
            str(record["activity_time"])
        )

        record["activity_time"] = dt.astimezone(
            ZoneInfo("Asia/Kolkata")
        ).strftime("%d-%m-%Y %I:%M:%S %p")

        record["anomaly_score"] = round(
            float(record["anomaly_score"]), 5
        )

    # Calculate activity statistics
    total = len(user_results)

    anomaly_count = int(
        (user_results["anomaly_status"] == "Anomaly").sum()
    )

    normal_count = int(
        (user_results["anomaly_status"] == "Normal").sum()
    )

    # Display anomaly dashboard
    return render_template(
        'anomalies.html',
        message=message,
        records=records,
        total=total,
        anomaly_count=anomaly_count,
        normal_count=normal_count
    )
# ==========================================
# LOGOUT WITH ACTIVITY LOGGING
# ==========================================

@app.route('/logout', methods=['POST'])
def logout():

    if 'user_id' in session:

        user_id = session['user_id']

        # Record logout before clearing session
        log_activity(
            user_id,
            "logout",
            status="success"
        )

    session.clear()

    return redirect(url_for('login'))


# ==========================================
# FILE SIZE ERROR
# ==========================================

@app.errorhandler(413)
def file_too_large(error):

    flash("File is too large. Maximum allowed file size is 100 MB.")

    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    return redirect(url_for('login'))

# ==========================================
# RESEND OTP
# ==========================================

@app.route('/resend-otp/<purpose>', methods=['POST'])
def resend_otp(purpose):

    if purpose == "login":
        challenge_id = session.get("login_challenge_id")
        redirect_page = "verify_login"

    elif purpose == "registration":
        challenge_id = session.get("registration_challenge_id")
        redirect_page = "verify_registration"

    else:
        flash("Invalid OTP request.", "error")
        return redirect(url_for("login"))

    if not challenge_id:
        flash("Verification session expired. Please start again.", "error")
        return redirect(url_for("login"))

    success, message = resend_otp_challenge(
        challenge_id,
        purpose
    )

    flash(message, "success" if success else "error")

    return redirect(url_for(redirect_page))
# ==========================================
# START APPLICATION
# ==========================================

if __name__ == '__main__':

    init_db()

    get_encryption_key()

    app.run(debug=True)