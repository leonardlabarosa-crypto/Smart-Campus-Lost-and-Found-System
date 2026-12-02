import os
import sqlite3
import json
import hashlib
import hmac
import re
import smtplib
import ssl
from email.message import EmailMessage
from io import BytesIO
from datetime import datetime, timedelta
from pathlib import Path
from secrets import token_hex, token_urlsafe
from contextlib import contextmanager
from urllib.parse import urlparse
from uuid import uuid4

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from PIL import Image, UnidentifiedImageError
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from data_structures import HashTable


app = Flask(__name__)
DEBUG_MODE = os.getenv("FLASK_DEBUG", "false").lower() == "true"
configured_secret_key = os.getenv("SECRET_KEY", "").strip()
if configured_secret_key.startswith(("replace-", "your-")):
    configured_secret_key = ""
if not configured_secret_key:
    if not DEBUG_MODE:
        raise RuntimeError(
            "Set a non-placeholder SECRET_KEY before starting outside local development."
        )
    configured_secret_key = token_urlsafe(32)
elif len(configured_secret_key) < 32:
    raise RuntimeError("SECRET_KEY must be at least 32 characters long.")
app.secret_key = configured_secret_key
configured_secure_cookie = os.getenv("SESSION_COOKIE_SECURE", "").strip().lower()
if not DEBUG_MODE and configured_secure_cookie not in {"", "true"}:
    raise RuntimeError("SESSION_COOKIE_SECURE must be true outside local development.")
secure_cookie = (
    configured_secure_cookie == "true"
    if DEBUG_MODE
    else True
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=secure_cookie,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    SESSION_REFRESH_EACH_REQUEST=False,
)

configured_database_path = os.getenv("CAMPUS_DB_PATH", "").strip()
DB = (
    Path(configured_database_path)
    if configured_database_path
    else Path(__file__).with_name("campus.db")
)
LEGACY_DATA = Path(__file__).with_name("items.json")
UPLOAD_FOLDER = Path(__file__).with_name("static") / "uploads"
CLAIM_PROOF_FOLDER = Path(__file__).with_name("claim_proofs")
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_IMAGE_DIMENSION = 4096
MAX_IMAGE_PIXELS = 16_000_000
items = HashTable()
VALID_STATUSES = {"Lost", "Found", "Claimed"}
ITEM_CATEGORIES = (
    "Electronics",
    "Clothing & Accessories",
    "Bags & Backpacks",
    "Books & School Supplies",
    "Keys & Access Cards",
    "Personal Items",
    "Sports & Recreation",
    "Documents & IDs",
)
CATEGORY_CHOICES = (*ITEM_CATEGORIES, "Other")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VALID_USER_TYPES = {"Student", "Faculty", "Staff"}
EMAIL_MATCH_THRESHOLD = 6
MATCH_DESCRIPTION_STOPWORDS = {
    "a",
    "an",
    "and",
    "at",
    "by",
    "for",
    "found",
    "from",
    "in",
    "inside",
    "is",
    "it",
    "lost",
    "of",
    "on",
    "the",
    "to",
    "with",
}


def conn():
    connection = sqlite3.connect(DB)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def database():
    connection = conn()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init():
    with database() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('student','admin')),
                email TEXT,
                email_verified INTEGER NOT NULL DEFAULT 0,
                contact TEXT,
                auth_version INTEGER NOT NULL DEFAULT 0,
                user_type TEXT NOT NULL DEFAULT 'Student'
                    CHECK(user_type IN ('Student','Faculty','Staff')),
                password_reset_required INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS items(
                item_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('Lost','Found','Claimed')),
                description TEXT NOT NULL,
                location TEXT NOT NULL,
                date_reported TEXT NOT NULL,
                contact TEXT NOT NULL,
                owner_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                image_path TEXT,
                moderation_status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK(moderation_status IN ('Pending','Approved','Rejected')),
                FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS notifications(
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                item_id TEXT,
                created TEXT NOT NULL,
                seen INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(item_id) REFERENCES items(item_id) ON DELETE SET NULL
            );
            CREATE TABLE IF NOT EXISTS found_reports(
                item_id TEXT PRIMARY KEY,
                finder_id INTEGER NOT NULL,
                finder_name TEXT NOT NULL,
                contact_number TEXT NOT NULL,
                pickup_location TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(item_id) REFERENCES items(item_id) ON DELETE CASCADE,
                FOREIGN KEY(finder_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS claims(
                id INTEGER PRIMARY KEY,
                item_id TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK(status IN ('Pending','Approved','Rejected')),
                proof_image_path TEXT,
                pickup_location TEXT,
                collected_at TEXT,
                UNIQUE(item_id,user_id),
                FOREIGN KEY(item_id) REFERENCES items(item_id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS password_reset_tokens(
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS email_verification_tokens(
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                email TEXT NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS match_notifications(
                id INTEGER PRIMARY KEY,
                lost_item_id TEXT NOT NULL,
                found_item_id TEXT NOT NULL,
                recipient_user_id INTEGER NOT NULL,
                match_score INTEGER NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'Pending',
                email_status TEXT NOT NULL,
                email_attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_attempt_at TEXT,
                email_sent_at TEXT,
                email_error TEXT,
                UNIQUE(lost_item_id,found_item_id),
                FOREIGN KEY(lost_item_id) REFERENCES items(item_id) ON DELETE CASCADE,
                FOREIGN KEY(found_item_id) REFERENCES items(item_id) ON DELETE CASCADE,
                FOREIGN KEY(recipient_user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS login_attempts(
                scope_hash TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL,
                window_started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        user_columns = {
            row["name"] for row in c.execute("PRAGMA table_info(users)").fetchall()
        }
        if "email" not in user_columns:
            c.execute("ALTER TABLE users ADD COLUMN email TEXT")
        if "email_verified" not in user_columns:
            c.execute(
                "ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0"
            )
        if "contact" not in user_columns:
            c.execute("ALTER TABLE users ADD COLUMN contact TEXT")
        if "password_reset_required" not in user_columns:
            c.execute(
                "ALTER TABLE users ADD COLUMN password_reset_required INTEGER NOT NULL DEFAULT 0"
            )
        if "auth_version" not in user_columns:
            c.execute(
                "ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0"
            )
            c.execute("UPDATE users SET auth_version=1")
        if "user_type" not in user_columns:
            c.execute(
                """
                ALTER TABLE users ADD COLUMN user_type TEXT NOT NULL DEFAULT 'Student'
                    CHECK(user_type IN ('Student','Faculty','Staff'))
                """
            )
        c.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
            ON users(email COLLATE NOCASE)
            WHERE email IS NOT NULL AND email != ''
            """
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_notifications_user_seen ON notifications(user_id,seen)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_password_reset_user ON password_reset_tokens(user_id)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_email_verification_user ON email_verification_tokens(user_id)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_match_notifications_email_queue "
            "ON match_notifications(email_status)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_login_attempts_updated "
            "ON login_attempts(updated_at)"
        )
        match_notification_columns = {
            row["name"]
            for row in c.execute(
                "PRAGMA table_info(match_notifications)"
            ).fetchall()
        }
        if "review_status" not in match_notification_columns:
            c.execute(
                """
                ALTER TABLE match_notifications
                ADD COLUMN review_status TEXT NOT NULL DEFAULT 'Pending'
                """
            )
        item_columns = {
            row["name"] for row in c.execute("PRAGMA table_info(items)").fetchall()
        }
        if "image_path" not in item_columns:
            c.execute("ALTER TABLE items ADD COLUMN image_path TEXT")
        if "moderation_status" not in item_columns:
            c.execute(
                """
                ALTER TABLE items ADD COLUMN moderation_status TEXT NOT NULL
                    DEFAULT 'Pending'
                    CHECK(moderation_status IN ('Pending','Approved','Rejected'))
                """
            )
        claim_columns = {
            row["name"] for row in c.execute("PRAGMA table_info(claims)").fetchall()
        }
        if "proof_image_path" not in claim_columns:
            c.execute("ALTER TABLE claims ADD COLUMN proof_image_path TEXT")
        if "pickup_location" not in claim_columns:
            c.execute("ALTER TABLE claims ADD COLUMN pickup_location TEXT")
        if "collected_at" not in claim_columns:
            c.execute("ALTER TABLE claims ADD COLUMN collected_at TEXT")
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_items_status ON items(status)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_items_moderation_status ON items(moderation_status)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_items_owner_id ON items(owner_id)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_claims_item_status ON claims(item_id,status)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_claims_user_status ON claims(user_id,status)"
        )

        configured_admin_username = os.getenv("ADMIN_USERNAME", "").strip()
        if configured_admin_username:
            admin_username = configured_admin_username
        else:
            existing_admin = c.execute(
                "SELECT username FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()
            admin_username = existing_admin["username"] if existing_admin else "admin"
        admin_password = os.getenv("ADMIN_PASSWORD")
        admin = c.execute(
            "SELECT id FROM users WHERE username=?", (admin_username,)
        ).fetchone()
        if not admin:
            if not admin_password:
                admin_password = token_hex(18)
                app.logger.warning(
                    "No ADMIN_PASSWORD configured for the initial administrator; "
                    "set it and restart before using the account."
                )
            c.execute(
                "INSERT INTO users(username,password,role) VALUES(?,?,?)",
                (
                    admin_username,
                    generate_password_hash(admin_password),
                    "admin",
                ),
            )
        elif admin_password:
            c.execute(
                "UPDATE users SET password=?,auth_version=auth_version+1 WHERE username=?",
                (generate_password_hash(admin_password), admin_username),
            )
        else:
            app.logger.warning(
                "No ADMIN_PASSWORD set. The existing admin password will be preserved."
            )
    secure_claim_proof_storage()


def load():
    items.__init__()
    with database() as c:
        rows = c.execute("SELECT * FROM items").fetchall()

    if not rows and LEGACY_DATA.exists():
        try:
            records = json.loads(LEGACY_DATA.read_text(encoding="utf-8"))
            if not isinstance(records, list):
                raise ValueError("items.json must contain a list")
            with database() as c:
                for record in records:
                    required = {
                        "item_id",
                        "name",
                        "category",
                        "status",
                        "description",
                        "location",
                        "date_reported",
                        "contact",
                        "owner_id",
                    }
                    if not required.issubset(record):
                        continue
                    owner_id = record["owner_id"]
                    if not c.execute("SELECT id FROM users WHERE id=?", (owner_id,)).fetchone():
                        continue
                    c.execute(
                        """
                        INSERT OR IGNORE INTO items
                        (item_id,name,category,status,description,location,
                         date_reported,contact,owner_id,created_at,image_path)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            record["item_id"].upper(),
                            record["name"],
                            record["category"],
                            record["status"],
                            record["description"],
                            record["location"],
                            record["date_reported"],
                            record["contact"],
                            owner_id,
                            record.get("created_at", datetime.now().isoformat()),
                            record.get("image_path"),
                        ),
                    )
            with database() as c:
                rows = c.execute("SELECT * FROM items").fetchall()
        except (json.JSONDecodeError, OSError, ValueError) as error:
            app.logger.warning("Unable to migrate legacy items.json: %s", error)

    for row in rows:
        record = dict(row)
        items.insert(record["item_id"], record)


def item_by_id(item_id):
    with database() as c:
        row = c.execute(
            "SELECT * FROM items WHERE item_id=?",
            (item_id,),
        ).fetchone()
    return dict(row) if row else None


def all_items():
    with database() as c:
        rows = c.execute("SELECT * FROM items").fetchall()
    return [dict(row) for row in rows]


def save(record):
    with database() as c:
        cursor = c.execute(
            """
            UPDATE items SET name=?,category=?,status=?,description=?,
            location=?,date_reported=?,contact=?,image_path=? WHERE item_id=?
            """,
            (
                record["name"],
                record["category"],
                record["status"],
                record["description"],
                record["location"],
                record["date_reported"],
                record["contact"],
                record.get("image_path"),
                record["item_id"],
            ),
        )
        if cursor.rowcount != 1:
            abort(404)
    items.insert(record["item_id"], record)


def delete_item(item_id):
    record = item_by_id(item_id)
    with database() as c:
        claim_proof_paths = [
            row["proof_image_path"]
            for row in c.execute(
                "SELECT proof_image_path FROM claims WHERE item_id=?",
                (item_id,),
            ).fetchall()
        ]
        cursor = c.execute("DELETE FROM items WHERE item_id=?", (item_id,))
        if cursor.rowcount != 1:
            abort(404)
    items.delete(item_id)
    if record:
        remove_item_image(record.get("image_path"))
    for proof_path in claim_proof_paths:
        remove_claim_proof_image(proof_path)


def user():
    uid = session.get("uid")
    if not uid:
        return None
    with database() as c:
        row = c.execute(
            """
            SELECT id,username,role,email,email_verified,contact,user_type,
                   password_reset_required,auth_version
            FROM users WHERE id=?
            """,
            (uid,),
        ).fetchone()
    if not row or session.get("auth_version", 0) != row["auth_version"]:
        session.clear()
        return None
    account = dict(row)
    account.pop("auth_version")
    return account


def security_event(event):
    app.logger.warning(
        "Security event %s at endpoint=%s method=%s",
        event,
        request.endpoint or "<unmatched>",
        request.method,
    )


def rate_limit_key(scope):
    return hmac.new(
        app.secret_key.encode("utf-8"),
        scope.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def login_rate_keys(username):
    address = request.remote_addr or "unknown"
    normalized_username = username.strip().casefold()[:254]
    return (
        rate_limit_key(f"login-ip:{address}"),
        rate_limit_key(f"login-account:{address}:{normalized_username}"),
    )


def rate_limit_exceeded(scope_hashes, limit, window, consume=False, event=None):
    now = datetime.now().replace(microsecond=0)
    now_text = now.isoformat()
    cutoff_text = (now - window).isoformat()
    rows = {}
    limited = False
    newly_limited = False
    with database() as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute(
            "DELETE FROM login_attempts WHERE updated_at<?",
            ((now - timedelta(days=1)).isoformat(),),
        )
        for scope_hash in scope_hashes:
            row = c.execute(
                """
                SELECT attempts,window_started_at FROM login_attempts
                WHERE scope_hash=?
                """,
                (scope_hash,),
            ).fetchone()
            rows[scope_hash] = (
                row
                if row and row["window_started_at"] >= cutoff_text
                else None
            )
        limited_rows = [
            (scope_hash, row)
            for scope_hash, row in rows.items()
            if row and row["attempts"] >= limit
        ]
        if limited_rows:
            limited = True
            for scope_hash, row in limited_rows:
                if row["attempts"] == limit:
                    c.execute(
                        """
                        UPDATE login_attempts
                        SET attempts=attempts+1,updated_at=?
                        WHERE scope_hash=?
                        """,
                        (now_text, scope_hash),
                    )
                    newly_limited = True
        elif consume:
            for scope_hash, row in rows.items():
                if row:
                    c.execute(
                        """
                        UPDATE login_attempts
                        SET attempts=attempts+1,updated_at=?
                        WHERE scope_hash=?
                        """,
                        (now_text, scope_hash),
                    )
                else:
                    c.execute(
                        """
                        INSERT INTO login_attempts
                        (scope_hash,attempts,window_started_at,updated_at)
                        VALUES(?,1,?,?)
                        ON CONFLICT(scope_hash) DO UPDATE SET
                            attempts=1,window_started_at=excluded.window_started_at,
                            updated_at=excluded.updated_at
                        """,
                        (scope_hash, now_text, now_text),
                    )
    if newly_limited and event:
        security_event(event)
    return limited


def clear_login_attempts(scope_hashes):
    with database() as c:
        c.executemany(
            "DELETE FROM login_attempts WHERE scope_hash=?",
            [(scope_hash,) for scope_hash in scope_hashes],
        )


def notify(uid, message, item_id):
    if not uid:
        return
    with database() as c:
        c.execute(
            """
            INSERT INTO notifications(user_id,message,item_id,created)
            VALUES(?,?,?,?)
            """,
            (
                uid,
                message,
                item_id,
                datetime.now().isoformat(timespec="seconds"),
            ),
        )


def description_tokens(value):
    return {
        token
        for token in re.findall(r"[a-z0-9]+", (value or "").casefold())
        if token not in MATCH_DESCRIPTION_STOPWORDS
    }


def score(a, b):
    score_value = 0
    an = a["name"].strip().casefold()
    bn = b["name"].strip().casefold()
    score_value += 3 if an == bn else (2 if an in bn or bn in an else 0)
    score_value += (
        2
        if a["category"].strip().casefold() == b["category"].strip().casefold()
        else 0
    )
    score_value += min(
        2,
        len(
            description_tokens(a.get("description"))
            & description_tokens(b.get("description"))
        ),
    )
    score_value += (
        1
        if a["location"].strip().casefold() == b["location"].strip().casefold()
        else 0
    )
    if valid_date(a.get("date_reported")) and valid_date(b.get("date_reported")):
        days_apart = abs(
            (
                datetime.strptime(a["date_reported"], "%Y-%m-%d").date()
                - datetime.strptime(b["date_reported"], "%Y-%m-%d").date()
            ).days
        )
        if days_apart <= 1:
            score_value += 2
        elif days_apart <= 7:
            score_value += 1
    return score_value


def possible_matches(report, limit=5, candidates=None):
    if (
        report.get("moderation_status") != "Approved"
        or report.get("status") not in {"Lost", "Found"}
    ):
        return []

    suggestions = []
    opposite_status = "Found" if report["status"] == "Lost" else "Lost"
    candidate_records = all_items() if candidates is None else candidates
    with database() as c:
        dismissed_pairs = {
            (row["lost_item_id"], row["found_item_id"])
            for row in c.execute(
                """
                SELECT lost_item_id,found_item_id
                FROM match_notifications
                WHERE review_status='Dismissed'
                """
            ).fetchall()
        }
    for candidate in candidate_records:
        if (
            candidate.get("moderation_status") != "Approved"
            or candidate.get("status") != opposite_status
            or candidate["item_id"] == report["item_id"]
        ):
            continue
        pair = (
            (report["item_id"], candidate["item_id"])
            if report["status"] == "Lost"
            else (candidate["item_id"], report["item_id"])
        )
        if pair in dismissed_pairs:
            continue

        match_score = score(report, candidate)
        reasons = []
        report_name = report["name"].strip().lower()
        candidate_name = candidate["name"].strip().lower()
        if (
            report_name == candidate_name
            or report_name in candidate_name
            or candidate_name in report_name
        ):
            reasons.append("Similar item name")
        if report["category"].strip().lower() == candidate["category"].strip().lower():
            reasons.append("Same category")
        description_overlap = description_tokens(
            report.get("description")
        ) & description_tokens(candidate.get("description"))
        if description_overlap:
            reasons.append("Description details overlap")
        if report["location"].strip().lower() == candidate["location"].strip().lower():
            reasons.append("Same location")

        if valid_date(report.get("date_reported")) and valid_date(
            candidate.get("date_reported")
        ):
            days_apart = abs(
                (
                    datetime.strptime(report["date_reported"], "%Y-%m-%d").date()
                    - datetime.strptime(candidate["date_reported"], "%Y-%m-%d").date()
                ).days
            )
            if days_apart <= 1:
                reasons.append("Dates are within a day")
            elif days_apart <= 7:
                reasons.append("Dates are within a week")

        if match_score >= 3:
            suggestions.append(
                {
                    **candidate,
                    "match_score": match_score,
                    "match_reasons": reasons,
                }
            )

    suggestions.sort(
        key=lambda candidate: (
            candidate["match_score"],
            candidate.get("created_at", ""),
        ),
        reverse=True,
    )
    return suggestions[:limit]


def _match_report(report):
    if (
        report.get("moderation_status") != "Approved"
        or report.get("status") not in {"Lost", "Found"}
    ):
        return
    for existing in all_items():
        if (
            existing.get("moderation_status") == "Approved"
            and existing.get("status") in {"Lost", "Found"}
            and existing["item_id"] != report["item_id"]
            and {existing["status"], report["status"]} == {"Lost", "Found"}
        ):
            match_score = score(existing, report)
            if match_score < 3:
                continue

            lost_report = report if report["status"] == "Lost" else existing
            found_report = report if report["status"] == "Found" else existing
            description_overlap = len(
                description_tokens(lost_report.get("description"))
                & description_tokens(found_report.get("description"))
            )
            category_matches = (
                lost_report["category"].strip().casefold()
                == found_report["category"].strip().casefold()
            )
            location_matches = (
                lost_report["location"].strip().casefold()
                == found_report["location"].strip().casefold()
            )
            lost_owner_id = lost_report.get("owner_id")
            found_owner_id = found_report.get("owner_id")
            if (
                match_score < EMAIL_MATCH_THRESHOLD
                or description_overlap < 2
                or not (category_matches or location_matches)
            ):
                email_status = "skipped_weak"
            elif lost_owner_id == found_owner_id:
                email_status = "skipped_same_user"
            else:
                email_status = "skipped_unverified"

            created = datetime.now().isoformat(timespec="seconds")
            with database() as c:
                recipient = None
                if email_status != "skipped_weak" and lost_owner_id:
                    recipient = c.execute(
                        "SELECT email,email_verified FROM users WHERE id=?",
                        (lost_owner_id,),
                    ).fetchone()
                    if email_status != "skipped_same_user":
                        if (
                            recipient
                            and recipient["email_verified"]
                            and recipient["email"]
                            and valid_gmail_address(recipient["email"])
                        ):
                            email_status = "pending"
                        elif recipient and recipient["email"]:
                            email_status = "skipped_unverified"
                        else:
                            email_status = "skipped_unverified"

                inserted = c.execute(
                    """
                    INSERT OR IGNORE INTO match_notifications
                    (lost_item_id,found_item_id,recipient_user_id,match_score,
                     email_status,created_at)
                    VALUES(?,?,?,?,?,?)
                    """,
                    (
                        lost_report["item_id"],
                        found_report["item_id"],
                        lost_owner_id,
                        match_score,
                        email_status,
                        created,
                    ),
                ).rowcount
                if not inserted:
                    continue

                if match_score >= 4:
                    notification_rows = (
                        (
                            existing.get("owner_id"),
                            f"Possible match: {report['name']} ({report['item_id']}). Review the report.",
                            report["item_id"],
                        ),
                        (
                            report.get("owner_id"),
                            f"Possible match: {existing['name']} ({existing['item_id']}). Review the report.",
                            existing["item_id"],
                        ),
                    )
                    for owner_id, message, item_id in notification_rows:
                        if owner_id:
                            c.execute(
                                """
                                INSERT INTO notifications(user_id,message,item_id,created)
                                SELECT ?,?,?,?
                                WHERE NOT EXISTS(
                                    SELECT 1 FROM notifications
                                    WHERE user_id=? AND item_id=? AND message=?
                                )
                                """,
                                (
                                    owner_id,
                                    message,
                                    item_id,
                                    created,
                                    owner_id,
                                    item_id,
                                    message,
                                ),
                            )


def match(report):
    try:
        _match_report(report)
    except sqlite3.Error as error:
        app.logger.error(
            "Automatic item matching failed (%s)", type(error).__name__
        )
        return False
    return True


def published_items():
    return [
        record
        for record in all_items()
        if record.get("moderation_status") == "Approved"
    ]


def item_id_exists(item_id):
    with database() as c:
        return c.execute(
            "SELECT 1 FROM items WHERE item_id=?",
            (item_id,),
        ).fetchone() is not None


def valid_item_id(value):
    if not isinstance(value, str):
        return False
    value = value.strip()
    return bool(
        value
        and value.upper() not in {"N/A", "NA"}
        and len(value) <= 30
        and value.isalnum()
    )


def valid_item_text(value):
    return isinstance(value, str) and all(
        char.isprintable() or char in "\r\n\t" for char in value
    )


def generate_item_id():
    while True:
        item_id = f"ITEM{uuid4().hex[:12].upper()}"
        if not item_id_exists(item_id):
            return item_id


def valid_text_fields(record, keys):
    return all(
        isinstance(record.get(key), str)
        and record[key].strip()
        for key in keys
    )

def valid_date(value):
    try:
        datetime.strptime(value, "%Y-%m-%d")
        return True
    except (TypeError, ValueError):
        return False


def valid_report_date(value):
    if not valid_date(value):
        return False
    return datetime.strptime(value, "%Y-%m-%d").date() <= datetime.now().date()


def valid_email(value):
    return (
        isinstance(value, str)
        and len(value) <= 254
        and EMAIL_PATTERN.fullmatch(value) is not None
    )


CONTACT_PHONE_PATTERNS = (
    re.compile(r"09\d{9}"),
    re.compile(r"\+639\d{9}"),
    re.compile(r"639\d{9}"),
)
GMAIL_PATTERN = re.compile(
    r"([A-Za-z0-9](?:[A-Za-z0-9.+]*[A-Za-z0-9])?)@gmail\.com",
    re.IGNORECASE,
)
CONTACT_ERROR = "Please enter a valid contact number or Gmail address."


def valid_gmail_address(value):
    match = GMAIL_PATTERN.fullmatch(value) if isinstance(value, str) else None
    return bool(
        match
        and len(match.group(1)) <= 64
        and ".." not in match.group(1)
    )


def normalize_contact(value):
    if not isinstance(value, str):
        return None

    contact = value.strip()
    if not contact:
        return None

    if any(pattern.fullmatch(contact) for pattern in CONTACT_PHONE_PATTERNS):
        if contact.startswith("09"):
            return f"+63{contact[1:]}"
        if contact.startswith("639"):
            return f"+{contact}"
        return contact

    match = GMAIL_PATTERN.fullmatch(contact)
    if not match:
        return None
    username = match.group(1)
    if len(username) > 64 or ".." in username:
        return None
    return contact.lower()


def contact_error(value):
    if isinstance(value, str) and "@" in value:
        return "Please enter a valid Gmail address."
    if isinstance(value, str) and value.strip():
        return "Please enter a valid Philippine mobile number."
    return CONTACT_ERROR


def password_email_settings():
    host = os.getenv("SMTP_HOST", "").strip()
    sender = os.getenv("SMTP_FROM_EMAIL", "").strip()
    public_base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not host or not sender or not public_base:
        return None

    try:
        port = int(os.getenv("SMTP_PORT", "587"))
    except ValueError as error:
        raise RuntimeError("SMTP_PORT must be a valid port number.") from error
    if not 1 <= port <= 65535:
        raise RuntimeError("SMTP_PORT must be between 1 and 65535.")

    parsed_base = urlparse(public_base)
    if (
        parsed_base.scheme not in {"http", "https"}
        or not parsed_base.netloc
        or parsed_base.username
        or parsed_base.password
    ):
        raise RuntimeError("PUBLIC_BASE_URL must be an http or https site URL.")

    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    if bool(username) != bool(password):
        raise RuntimeError(
            "Set both SMTP_USERNAME and SMTP_PASSWORD, or leave both empty."
        )

    return {
        "host": host,
        "port": port,
        "sender": sender,
        "public_base": public_base,
        "username": username,
        "password": password,
        "use_tls": os.getenv("SMTP_USE_TLS", "true").lower() == "true",
    }


def send_password_reset_email(recipient, reset_url):
    send_email_message(
        recipient,
        "Reset your Campus Lost & Found password",
        "We received a request to reset your Campus Lost & Found password.\n\n"
        f"Use this link within 30 minutes:\n{reset_url}\n\n"
        "If you did not request this, you can ignore this email.",
    )


def send_email_message(recipient, subject, body):
    settings = password_email_settings()
    if not settings:
        raise RuntimeError("Outgoing email is not configured.")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings["sender"]
    message["To"] = recipient
    message.set_content(body)

    with smtplib.SMTP(settings["host"], settings["port"], timeout=15) as smtp:
        if settings["use_tls"]:
            smtp.starttls(context=ssl.create_default_context())
        if settings["username"]:
            smtp.login(settings["username"], settings["password"])
        refused = smtp.send_message(message)
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)


def send_email_verification_email(recipient, verification_url):
    send_email_message(
        recipient,
        "Verify your Campus Lost & Found email address",
        "Confirm that this Gmail address belongs to your Campus Lost & Found account "
        "by opening this link within 24 hours:\n\n"
        f"{verification_url}\n\n"
        "If you did not request this, you can ignore this email.",
    )


def send_match_notification_email(recipient):
    settings = password_email_settings()
    if not settings:
        raise RuntimeError("Outgoing email is not configured.")
    send_email_message(
        recipient,
        "Possible match for your lost item",
        "A possible match has been found for one of your lost-item reports.\n\n"
        "Sign in to your account and open your dashboard to review it:\n"
        f"{settings['public_base']}/login\n\n"
        "This is only a suggestion. Claims still require the existing review process.",
    )


def process_pending_match_emails(limit=20):
    if limit < 1:
        raise ValueError("limit must be positive.")
    with database() as c:
        rows = c.execute(
            """
            SELECT match_notifications.*,users.email,users.email_verified,
                   lost.status AS lost_status,
                   lost.moderation_status AS lost_moderation_status,
                   found.status AS found_status,
                   found.moderation_status AS found_moderation_status
            FROM match_notifications
            JOIN users ON users.id=match_notifications.recipient_user_id
            JOIN items AS lost ON lost.item_id=match_notifications.lost_item_id
            JOIN items AS found ON found.item_id=match_notifications.found_item_id
            WHERE match_notifications.email_status='pending'
              AND match_notifications.review_status!='Dismissed'
            ORDER BY match_notifications.id
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    processed = 0
    for row in rows:
        attempt_time = datetime.now()
        with database() as c:
            claimed = c.execute(
                """
                UPDATE match_notifications
                SET email_status='sending',email_attempts=email_attempts+1,
                    last_attempt_at=?
                WHERE id=? AND email_status='pending'
                  AND review_status!='Dismissed'
                """,
                (attempt_time.isoformat(), row["id"]),
            ).rowcount
        if not claimed:
            continue
        processed += 1

        if (
            not row["email_verified"]
            or not row["email"]
            or not valid_gmail_address(row["email"])
        ):
            with database() as c:
                c.execute(
                    """
                    UPDATE match_notifications
                    SET email_status='skipped_unverified'
                    WHERE id=? AND email_status='sending'
                    """,
                    (row["id"],),
                )
            continue
        if (
            row["lost_status"] != "Lost"
            or row["lost_moderation_status"] != "Approved"
            or row["found_status"] != "Found"
            or row["found_moderation_status"] != "Approved"
        ):
            with database() as c:
                c.execute(
                    """
                    UPDATE match_notifications
                    SET email_status='skipped_ineligible'
                    WHERE id=? AND email_status='sending'
                    """,
                    (row["id"],),
                )
            continue

        try:
            send_match_notification_email(row["email"])
        except (OSError, smtplib.SMTPException, RuntimeError) as error:
            with database() as c:
                c.execute(
                    """
                    UPDATE match_notifications
                    SET email_status='failed',email_error=?
                    WHERE id=? AND email_status='sending'
                    """,
                    (type(error).__name__, row["id"]),
                )
            app.logger.warning(
                "Match email delivery failed for match notification %s (%s)",
                row["id"],
                type(error).__name__,
            )
        else:
            with database() as c:
                c.execute(
                    """
                    UPDATE match_notifications
                    SET email_status='sent',email_sent_at=?,email_error=NULL
                    WHERE id=? AND email_status='sending'
                    """,
                    (datetime.now().isoformat(timespec="seconds"), row["id"]),
                )
    return processed


def recovery_rate_limited():
    address = request.remote_addr or "unknown"
    limited = rate_limit_exceeded(
        (rate_limit_key(f"recovery-ip:{address}"),),
        limit=5,
        window=timedelta(minutes=30),
        consume=True,
        event="password_recovery_rate_limited",
    )
    return limited


def save_validated_image(upload, destination_folder, private=False):
    if not upload or not upload.filename:
        return None

    try:
        with Image.open(upload.stream) as image:
            if image.format not in {"JPEG", "PNG", "WEBP"}:
                raise ValueError("Choose a JPEG, PNG, or WebP image.")
            if image.width > MAX_IMAGE_DIMENSION or image.height > MAX_IMAGE_DIMENSION:
                raise ValueError("Image dimensions must not exceed 4096 by 4096 pixels.")
            if image.width * image.height > MAX_IMAGE_PIXELS:
                raise ValueError("Image is too large to process.")
            image.load()
            normalized = image.convert("RGB")
            output = BytesIO()
            normalized.save(output, format="JPEG", quality=85, optimize=True)
    except ValueError:
        raise
    except (OSError, UnidentifiedImageError, Image.DecompressionBombError) as error:
        raise ValueError("The uploaded file is not a valid supported image.") from error

    filename = f"{uuid4().hex}.jpg"
    destination_path = destination_folder / filename
    temporary_path = destination_folder / f".{uuid4().hex}.tmp"
    try:
        if private and destination_folder.is_symlink():
            raise OSError("private image storage path must not be a symbolic link")
        destination_folder.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700 if private else 0o755,
        )
        if private and os.name == "posix":
            os.chmod(destination_folder, 0o700)
        with temporary_path.open("xb") as image_file:
            if os.name == "posix":
                os.chmod(temporary_path, 0o600 if private else 0o644)
            image_file.write(output.getvalue())
        os.replace(temporary_path, destination_path)
    except OSError as error:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as cleanup_error:
            app.logger.error(
                "Unable to remove a partial image upload (%s)",
                type(cleanup_error).__name__,
                exc_info=(
                    type(cleanup_error),
                    cleanup_error,
                    cleanup_error.__traceback__,
                ),
            )
        app.logger.error(
            "Unable to store an uploaded image (%s)",
            type(error).__name__,
            exc_info=(type(error), error, error.__traceback__),
        )
        raise ValueError("The image could not be saved. Please try again.") from error
    return filename


def save_item_image(upload):
    filename = save_validated_image(upload, UPLOAD_FOLDER)
    return f"uploads/{filename}" if filename else None


def save_claim_proof_image(upload):
    return save_validated_image(upload, CLAIM_PROOF_FOLDER, private=True)


def secure_claim_proof_storage():
    if os.name != "posix" or not CLAIM_PROOF_FOLDER.exists():
        return
    if CLAIM_PROOF_FOLDER.is_symlink():
        app.logger.error("Claim-proof storage must not be a symbolic link")
        return
    try:
        os.chmod(CLAIM_PROOF_FOLDER, 0o700)
    except OSError as error:
        app.logger.error(
            "Unable to secure the claim-proof directory (%s)",
            type(error).__name__,
            exc_info=(type(error), error, error.__traceback__),
        )
    for proof_file in CLAIM_PROOF_FOLDER.iterdir():
        if proof_file.is_symlink() or not proof_file.is_file():
            continue
        try:
            os.chmod(proof_file, 0o600)
        except OSError as error:
            app.logger.error(
                "Unable to secure a stored claim-proof file (%s)",
                type(error).__name__,
                exc_info=(type(error), error, error.__traceback__),
            )


def claim_proof_file(filename):
    if (
        not filename
        or Path(filename).name != filename
        or CLAIM_PROOF_FOLDER.is_symlink()
    ):
        return None
    proof_file = CLAIM_PROOF_FOLDER / filename
    if proof_file.is_symlink() or not proof_file.is_file():
        return None
    return proof_file


def remove_stored_image(image_file):
    try:
        image_file.unlink()
    except FileNotFoundError:
        pass
    except OSError as error:
        app.logger.error(
            "Unable to remove a stored image (%s)",
            type(error).__name__,
            exc_info=(type(error), error, error.__traceback__),
        )


def remove_item_image(image_path):
    if not image_path or not image_path.startswith("uploads/"):
        return
    filename = Path(image_path).name
    if filename != image_path[len("uploads/"):]:
        return
    image_file = UPLOAD_FOLDER / filename
    remove_stored_image(image_file)


def remove_claim_proof_image(filename):
    if not filename or Path(filename).name != filename:
        return
    proof_file = CLAIM_PROOF_FOLDER / filename
    remove_stored_image(proof_file)


def prepare_item(request_form):
    keys = (
        "name",
        "category",
        "status",
        "description",
        "location",
        "date_reported",
        "contact",
    )
    return {
        key: request_form.get(key, "").strip()
        for key in keys
    }


def can_view_contact(record, current_user):
    if not current_user:
        return False
    if current_user["role"] == "admin" or record.get("owner_id") == current_user["id"]:
        return True
    with database() as c:
        approved = c.execute(
            """
            SELECT id FROM claims
            WHERE item_id=? AND user_id=? AND status='Approved'
            """,
            (record["item_id"], current_user["id"]),
        ).fetchone()
    return approved is not None


def decorate_contacts(records):
    current_user = user()
    claim_item_ids = set()
    if current_user and current_user["role"] != "admin":
        with database() as c:
            claim_item_ids = {
                row["item_id"]
                for row in c.execute(
                    """
                    SELECT item_id FROM claims
                    WHERE user_id=? AND status='Approved'
                    """,
                    (current_user["id"],),
                ).fetchall()
            }
    for record in records:
        record["can_view_contact"] = bool(
            current_user
            and (
                current_user["role"] == "admin"
                or record.get("owner_id") == current_user["id"]
                or record["item_id"] in claim_item_ids
            )
        )
    return records


@app.before_request
def csrf_protection():
    if session.get("uid") and request.endpoint not in {"profile", "logout", "static"}:
        current_user = user()
        if current_user and current_user.get("password_reset_required"):
            return redirect(url_for("profile"))
    if request.method != "POST":
        return None
    if request.path.startswith("/static"):
        return None
    if not session.get("csrf_token"):
        session["csrf_token"] = token_hex(32)
    supplied = request.form.get("csrf_token")
    if not supplied or not hmac.compare_digest(
        supplied,
        session["csrf_token"],
    ):
        security_event("csrf_rejected")
        abort(400, "Invalid or missing CSRF token")
    return None


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'; object-src 'none'; "
        "style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:"
    )
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    if request.endpoint != "static" and not response.headers.get("Cache-Control"):
        response.headers["Cache-Control"] = "no-store"
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


HTTP_ERROR_CONTENT = {
    400: ("Bad request", "Check the information you submitted and try again."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Page not found", "The page or item you requested could not be found."),
    405: ("Method not allowed", "This page does not support that type of request."),
    409: (
        "Request conflict",
        "The requested change conflicts with the latest record. Refresh and try again.",
    ),
    413: ("Upload too large", "The request exceeds the 5 MB upload limit."),
    500: ("Something went wrong", "We could not complete your request. Please try again later."),
}


def render_error_page(status_code):
    g.rendering_error_page = True
    title, message = HTTP_ERROR_CONTENT.get(
        status_code,
        ("Request failed", "We could not complete your request."),
    )
    return (
        render_template(
            "error.html",
            status_code=status_code,
            title=title,
            message=message,
        ),
        status_code,
    )


@app.errorhandler(HTTPException)
def handle_http_error(error):
    status_code = error.code or 500
    endpoint = request.endpoint or "<unmatched>"
    if status_code >= 500:
        original_error = getattr(error, "original_exception", None)
        if original_error:
            app.logger.error(
                "HTTP %s at %s %s (%s)",
                status_code,
                request.method,
                endpoint,
                type(original_error).__name__,
                exc_info=(
                    type(original_error),
                    original_error,
                    original_error.__traceback__,
                ),
            )
        else:
            app.logger.error(
                "HTTP %s at %s %s",
                status_code,
                request.method,
                endpoint,
            )
    elif status_code == 403:
        security_event("authorization_denied")
    elif status_code >= 400:
        app.logger.info(
            "HTTP %s at %s %s",
            status_code,
            request.method,
            endpoint,
        )
    return render_error_page(status_code)


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    app.logger.error(
        "Unhandled exception at %s %s (%s)",
        request.method,
        request.endpoint or "<unmatched>",
        type(error).__name__,
        exc_info=(type(error), error, error.__traceback__),
    )
    return render_error_page(500)


@app.context_processor
def ctx():
    if getattr(g, "rendering_error_page", False):
        return {
            "logged_user": None,
            "unread_count": 0,
            "csrf_token": "",
        }
    current_user = user()
    count = 0
    if current_user:
        with database() as c:
            count = c.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id=? AND seen=0",
                (current_user["id"],),
            ).fetchone()[0]
    if "csrf_token" not in session:
        session["csrf_token"] = token_hex(32)
    return {
        "logged_user": current_user,
        "unread_count": count,
        "csrf_token": session["csrf_token"],
    }


@app.route("/")
def index():
    current_user = user()
    records = sorted(
        published_items(),
        key=lambda record: record.get("created_at", ""),
        reverse=True,
    )
    dashboard = None
    dashboard_matches = []
    dashboard_match_source_count = 0
    if current_user and current_user["role"] != "admin":
        own_records = [
            record
            for record in records
            if record.get("owner_id") == current_user["id"]
        ]
        match_sources = [
            record for record in own_records if record["status"] in {"Lost", "Found"}
        ]
        dashboard_match_source_count = len(match_sources)
        matches_by_item = {}
        for source in match_sources:
            for suggestion in possible_matches(source, candidates=records):
                current = matches_by_item.get(suggestion["item_id"])
                if (
                    current is None
                    or suggestion["match_score"] > current["match_score"]
                ):
                    matches_by_item[suggestion["item_id"]] = {
                        **suggestion,
                        "source_item_id": source["item_id"],
                        "source_item_name": source["name"],
                    }
        dashboard_matches = sorted(
            matches_by_item.values(),
            key=lambda suggestion: (
                suggestion["match_score"],
                suggestion.get("created_at", ""),
            ),
            reverse=True,
        )[:8]
        with database() as c:
            claim_count = c.execute(
                "SELECT COUNT(*) FROM claims WHERE user_id=?",
                (current_user["id"],),
            ).fetchone()[0]
        dashboard = {
            "my_reports": len(own_records),
            "my_lost": sum(record["status"] == "Lost" for record in own_records),
            "my_found": sum(record["status"] == "Found" for record in own_records),
            "my_claims": claim_count,
        }
    return render_template(
        "home.html",
        records=decorate_contacts(records),
        dashboard=dashboard,
        dashboard_matches=dashboard_matches,
        dashboard_match_source_count=dashboard_match_source_count,
        current_user=current_user,
        category_choices=CATEGORY_CHOICES,
        category_filter="all",
        status_filter="all",
        query="",
    )


@app.route("/item/<iid>")
def item_detail(iid):
    record = item_by_id(iid)
    current_user = user()
    if not record or (
        record.get("moderation_status") != "Approved"
        and (not current_user or current_user["role"] != "admin")
    ):
        abort(404)
    decorated_record = dict(record)
    decorated_record["can_view_contact"] = can_view_contact(record, current_user)
    return render_template(
        "item_detail.html",
        record=decorated_record,
        current_user=current_user,
        possible_matches=possible_matches(record),
        claim_values={},
        claim_errors={},
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    field_errors = {}
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        contact = request.form.get("contact", "").strip()
        normalized_contact = normalize_contact(contact)
        user_type = request.form.get("user_type", "").strip()
        password = request.form.get("password", "")
        if len(name) < 3 or len(name) > 50:
            field_errors["username"] = "Username must be between 3 and 50 characters."
            flash("Username must be between 3 and 50 characters.", "error")
        elif not name.isalpha():
            field_errors["username"] = "Use letters only for your username."
            flash(
                "Username can contain letters only; numbers and symbols are not allowed.",
                "error",
            )
        elif not valid_email(email):
            field_errors["email"] = "Enter a valid recovery email address."
            flash("Enter a valid email address.", "error")
        elif not normalized_contact:
            field_errors["contact"] = contact_error(contact)
            flash(contact_error(contact), "error")
        elif user_type not in VALID_USER_TYPES:
            field_errors["user_type"] = "Choose a valid campus category."
            flash("Choose whether you are a student, faculty member, or staff member.", "error")
        elif len(password) < 8:
            field_errors["password"] = "Password must contain at least 8 characters."
            flash("Password must contain at least 8 characters.", "error")
        elif len(password) > 128:
            field_errors["password"] = "Password must not exceed 128 characters."
            flash("Password must not exceed 128 characters.", "error")
        elif not any(character.isupper() for character in password) or not any(
            character.isdigit() for character in password
        ):
            field_errors["password"] = "Include an uppercase letter and a number."
            flash("Password must contain an uppercase letter and a number.", "error")
        else:
            try:
                with database() as c:
                    c.execute(
                        """
                        INSERT INTO users(username,password,role,email,contact,user_type)
                        VALUES(?,?,?,?,?,?)
                        """,
                        (
                            name,
                            generate_password_hash(password),
                            "student",
                            email,
                            normalized_contact,
                            user_type,
                        ),
                    )
                flash("Account created. Log in now.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                with database() as c:
                    if c.execute(
                        "SELECT 1 FROM users WHERE username=?",
                        (name,),
                    ).fetchone():
                        field_errors["username"] = (
                            "That username is already registered."
                        )
                    if c.execute(
                        "SELECT 1 FROM users WHERE email=? COLLATE NOCASE",
                        (email,),
                    ).fetchone():
                        field_errors["email"] = (
                            "That email address is already registered."
                        )
                flash("Username or email is already registered.", "error")
    return render_template(
        "auth.html",
        mode="register",
        username_value=request.form.get("username", "").strip()
        if request.method == "POST"
        else "",
        email_value=request.form.get("email", "").strip()
        if request.method == "POST"
        else "",
        user_type_value=request.form.get("user_type", "").strip()
        if request.method == "POST"
        else "",
        field_errors=field_errors,
        contact_value=request.form.get("contact", "").strip()
        if request.method == "POST"
        else "",
    )


def renew_authenticated_session(user_id, auth_version):
    session.clear()
    session.permanent = True
    session["uid"] = user_id
    session["auth_version"] = auth_version
    session["csrf_token"] = token_hex(32)


@app.route("/login", methods=["GET", "POST"])
def login():
    field_errors = {}
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        attempt_keys = login_rate_keys(username)
        login_window = timedelta(minutes=15)
        if rate_limit_exceeded(
            attempt_keys,
            limit=10,
            window=login_window,
            event="login_rate_limited",
        ):
            flash("Too many login attempts. Try again in 15 minutes.", "error")
            return render_template(
                "auth.html",
                mode="login",
                username_value=username,
                field_errors={},
            )

        row = None
        if len(username) <= 254 and len(password) <= 128:
            with database() as c:
                row = c.execute(
                    """
                    SELECT id,username,password,role,password_reset_required,auth_version
                    FROM users WHERE username=?
                    """,
                    (username,),
                ).fetchone()
        if row and check_password_hash(row["password"], password):
            clear_login_attempts(attempt_keys)
            renew_authenticated_session(row["id"], row["auth_version"])
            if row["password_reset_required"]:
                return redirect(url_for("profile"))
            return redirect(url_for("admin") if row["role"] == "admin" else url_for("index"))
        rate_limit_exceeded(
            attempt_keys,
            limit=10,
            window=login_window,
            consume=True,
            event="login_rate_limited",
        )
        security_event("authentication_failed")
        field_errors["password"] = "Incorrect username or password."
        flash("Incorrect username or password.", "error")
    return render_template(
        "auth.html",
        mode="login",
        username_value=request.form.get("username", "").strip()
        if request.method == "POST"
        else "",
        field_errors=field_errors,
    )


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
def profile():
    current_user = user()
    if not current_user:
        flash("Log in to view your profile.", "error")
        return redirect(url_for("login"))

    contact_value = current_user.get("contact") or ""
    email_value = current_user.get("email") or ""
    username_value = current_user["username"]
    field_errors = {}
    if request.method == "POST":
        action = request.form.get("action", "change_password")
        current_password = request.form.get("current_password", "")
        with database() as c:
            account = c.execute(
                "SELECT password,email,email_verified FROM users WHERE id=?",
                (current_user["id"],),
            ).fetchone()

        if action == "update_email":
            email_value = request.form.get("email", "").strip().lower()
            new_email = email_value
            if not valid_email(new_email):
                field_errors["email"] = "Enter a valid recovery email address."
                flash("Enter a valid email address.", "error")
            elif not account or not check_password_hash(
                account["password"], current_password
            ):
                field_errors["email_password"] = "Current password is incorrect."
                flash("Current password is incorrect.", "error")
            else:
                try:
                    email_changed = (
                        new_email.casefold()
                        != (account["email"] or "").casefold()
                    )
                    with database() as c:
                        c.execute(
                            """
                            UPDATE users
                            SET email=?,
                                email_verified=CASE WHEN ? THEN 0 ELSE email_verified END
                            WHERE id=?
                            """,
                            (new_email, int(email_changed), current_user["id"]),
                        )
                        c.execute(
                            "DELETE FROM password_reset_tokens WHERE user_id=?",
                            (current_user["id"],),
                        )
                        if email_changed:
                            c.execute(
                                "DELETE FROM email_verification_tokens WHERE user_id=?",
                                (current_user["id"],),
                            )
                    flash(
                        "Recovery email updated. Verify a Gmail address in your profile "
                        "to receive match alerts."
                        if email_changed
                        else "Recovery email updated.",
                        "success",
                    )
                    return redirect(url_for("profile"))
                except sqlite3.IntegrityError:
                    flash("That email address is already associated with an account.", "error")
        elif action == "send_email_verification":
            email = (account["email"] or "").strip().lower() if account else ""
            if not account or not check_password_hash(
                account["password"], current_password
            ):
                field_errors["email_verification_password"] = (
                    "Current password is incorrect."
                )
                flash("Current password is incorrect.", "error")
            elif not valid_gmail_address(email):
                field_errors["email_verification"] = (
                    "A valid Gmail address is required for match alerts."
                )
                flash("A valid Gmail address is required for match alerts.", "error")
            elif account["email_verified"]:
                flash("This Gmail address is already verified.", "success")
                return redirect(url_for("profile"))
            else:
                try:
                    mail_settings = password_email_settings()
                except RuntimeError as error:
                    app.logger.error(
                        "Invalid email verification configuration (%s)",
                        type(error).__name__,
                    )
                    mail_settings = None
                if not mail_settings:
                    field_errors["email_verification"] = (
                        "Email delivery is not configured. Contact an administrator."
                    )
                    flash(field_errors["email_verification"], "error")
                else:
                    with database() as c:
                        recent_token = c.execute(
                            """
                            SELECT created_at FROM email_verification_tokens
                            WHERE user_id=? ORDER BY created_at DESC LIMIT 1
                            """,
                            (current_user["id"],),
                        ).fetchone()
                    cooldown_cutoff = (
                        datetime.now() - timedelta(minutes=5)
                    ).isoformat()
                    if recent_token and recent_token["created_at"] > cooldown_cutoff:
                        field_errors["email_verification"] = (
                            "Wait five minutes before requesting another verification email."
                        )
                        flash(field_errors["email_verification"], "error")
                    else:
                        token = token_urlsafe(32)
                        token_digest = reset_token_hash(token)
                        created = datetime.now()
                        with database() as c:
                            c.execute(
                                "DELETE FROM email_verification_tokens WHERE user_id=?",
                                (current_user["id"],),
                            )
                            c.execute(
                                """
                                INSERT INTO email_verification_tokens
                                (user_id,email,token_hash,expires_at,created_at)
                                VALUES(?,?,?,?,?)
                                """,
                                (
                                    current_user["id"],
                                    email,
                                    token_digest,
                                    (created + timedelta(hours=24)).isoformat(),
                                    created.isoformat(),
                                ),
                            )
                        verification_url = (
                            mail_settings["public_base"]
                            + url_for("verify_email", token=token)
                        )
                        try:
                            send_email_verification_email(email, verification_url)
                        except (
                            OSError,
                            smtplib.SMTPException,
                            RuntimeError,
                        ) as error:
                            app.logger.warning(
                                "Unable to deliver email verification (%s)",
                                type(error).__name__,
                            )
                            with database() as c:
                                c.execute(
                                    "DELETE FROM email_verification_tokens "
                                    "WHERE token_hash=?",
                                    (token_digest,),
                                )
                            field_errors["email_verification"] = (
                                "Unable to send the verification email. Check the email "
                                "configuration and try again later."
                            )
                            flash(field_errors["email_verification"], "error")
                        else:
                            flash(
                                "Verification link sent. It expires in 24 hours.",
                                "success",
                            )
                            return redirect(url_for("profile"))
        elif action == "update_contact":
            contact_value = request.form.get("contact", "").strip()
            normalized_contact = normalize_contact(contact_value)
            if not normalized_contact:
                field_errors["contact"] = contact_error(contact_value)
                flash(contact_error(contact_value), "error")
            elif not account or not check_password_hash(
                account["password"], current_password
            ):
                field_errors["contact_password"] = "Current password is incorrect."
                flash("Current password is incorrect.", "error")
            else:
                with database() as c:
                    c.execute(
                        "UPDATE users SET contact=? WHERE id=?",
                        (normalized_contact, current_user["id"]),
                    )
                flash("Contact information updated.", "success")
                return redirect(url_for("profile"))
        elif action == "update_username":
            username_value = request.form.get("username", "").strip()
            new_username = username_value
            if len(new_username) < 3 or len(new_username) > 50:
                field_errors["username"] = (
                    "Username must be between 3 and 50 characters."
                )
                flash("Username must be between 3 and 50 characters.", "error")
            elif not new_username.isalpha():
                field_errors["username"] = "Use letters only for your username."
                flash(
                    "Username can contain letters only; numbers and symbols are not allowed.",
                    "error",
                )
            elif not account or not check_password_hash(
                account["password"], current_password
            ):
                field_errors["username_password"] = (
                    "Current password is incorrect."
                )
                flash("Current password is incorrect.", "error")
            else:
                try:
                    with database() as c:
                        existing_username = c.execute(
                            """
                            SELECT id FROM users
                            WHERE username=? COLLATE NOCASE AND id != ?
                            """,
                            (new_username, current_user["id"]),
                        ).fetchone()
                        if existing_username:
                            field_errors["username"] = (
                                "That username is already registered."
                            )
                        else:
                            c.execute(
                                "UPDATE users SET username=? WHERE id=?",
                                (new_username, current_user["id"]),
                            )
                    if not field_errors:
                        flash("Your username has been updated.", "success")
                        return redirect(url_for("profile"))
                except sqlite3.IntegrityError:
                    field_errors["username"] = (
                        "That username is already registered."
                    )
                    flash("That username is already registered.", "error")
        elif action == "change_password":
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")
            if not account or not check_password_hash(
                account["password"], current_password
            ):
                field_errors["change_current_password"] = (
                    "Current password is incorrect."
                )
                flash("Current password is incorrect.", "error")
            elif len(new_password) < 8:
                field_errors["new_password"] = (
                    "New password must contain at least 8 characters."
                )
                flash("New password must contain at least 8 characters.", "error")
            elif len(new_password) > 128:
                field_errors["new_password"] = (
                    "New password must not exceed 128 characters."
                )
                flash("New password must not exceed 128 characters.", "error")
            elif not any(character.isupper() for character in new_password) or not any(
                character.isdigit() for character in new_password
            ):
                field_errors["new_password"] = (
                    "New password must include an uppercase letter and a number."
                )
                flash("New password must include an uppercase letter and a number.", "error")
            elif new_password != confirm_password:
                field_errors["confirm_password"] = (
                    "New password and confirmation do not match."
                )
                flash("New password and confirmation do not match.", "error")
            elif check_password_hash(account["password"], new_password):
                field_errors["new_password"] = (
                    "Choose a password different from your current password."
                )
                flash("Choose a password different from your current password.", "error")
            else:
                with database() as c:
                    c.execute(
                        """
                        UPDATE users
                        SET password=?,password_reset_required=0,
                            auth_version=auth_version+1
                        WHERE id=?
                        """,
                        (generate_password_hash(new_password), current_user["id"]),
                    )
                    c.execute(
                        "DELETE FROM password_reset_tokens WHERE user_id=?",
                        (current_user["id"],),
                    )
                    auth_version = c.execute(
                        "SELECT auth_version FROM users WHERE id=?",
                        (current_user["id"],),
                    ).fetchone()["auth_version"]
                renew_authenticated_session(current_user["id"], auth_version)
                flash("Your password has been updated.", "success")
                return redirect(url_for("profile"))
        else:
            abort(400)

    return render_template(
        "profile.html",
        current_user=current_user,
        contact_value=contact_value,
        email_value=email_value,
        username_value=username_value,
        can_verify_email=valid_gmail_address(email_value),
        field_errors=field_errors,
    )


def reset_token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@app.route("/verify-email/<token>", methods=["GET", "POST"])
def verify_email(token):
    if len(token) > 200:
        abort(404)
    token_digest = reset_token_hash(token)
    verified_user_id = None
    with database() as c:
        if request.method == "POST":
            c.execute("BEGIN IMMEDIATE")
        now = datetime.now().isoformat()
        verification = c.execute(
            """
            SELECT email_verification_tokens.user_id,
                   email_verification_tokens.email,users.email AS current_email
            FROM email_verification_tokens
            JOIN users ON users.id=email_verification_tokens.user_id
            WHERE email_verification_tokens.token_hash=?
              AND email_verification_tokens.expires_at>?
            """,
            (token_digest, now),
        ).fetchone()
        if (
            verification
            and verification["email"].casefold()
            == (verification["current_email"] or "").casefold()
            and valid_gmail_address(verification["email"])
        ):
            verified_user_id = verification["user_id"]
            if request.method == "POST":
                updated = c.execute(
                    """
                    UPDATE users SET email_verified=1
                    WHERE id=? AND email=? COLLATE NOCASE
                    """,
                    (verified_user_id, verification["email"]),
                ).rowcount
                if updated != 1:
                    verified_user_id = None
                else:
                    c.execute(
                        """
                        DELETE FROM email_verification_tokens
                        WHERE user_id=? AND token_hash=?
                        """,
                        (verified_user_id, token_digest),
                    )
                    c.execute(
                        """
                        UPDATE match_notifications
                        SET email_status='pending',email_error=NULL
                        WHERE recipient_user_id=?
                          AND email_status='skipped_unverified'
                          AND review_status!='Dismissed'
                          AND match_score>=?
                        """,
                        (verified_user_id, EMAIL_MATCH_THRESHOLD),
                    )

    if not verified_user_id:
        flash("This email verification link is invalid or expired.", "error")
        return redirect(url_for("login"))
    if request.method == "GET":
        return render_template("verify_email.html", token=token)

    flash("Your Gmail address has been verified.", "success")
    current_user = user()
    if current_user and current_user["id"] == verified_user_id:
        return redirect(url_for("profile"))
    return redirect(url_for("login"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    email_value = (
        request.form.get("email", "").strip().lower()
        if request.method == "POST"
        else ""
    )
    email_error = ""
    try:
        mail_settings = password_email_settings()
    except RuntimeError as error:
        app.logger.error(
            "Invalid password recovery configuration (%s)", type(error).__name__
        )
        mail_settings = None

    if request.method == "POST":
        if recovery_rate_limited():
            flash("Too many recovery requests. Try again in 30 minutes.", "error")
        elif not mail_settings:
            flash(
                "Email recovery is not configured. Contact an administrator for help.",
                "error",
            )
        else:
            if not valid_email(email_value):
                email_error = "Enter a valid email address."
                flash("Enter a valid email address.", "error")
            else:
                with database() as c:
                    account = c.execute(
                        "SELECT id FROM users WHERE email=? COLLATE NOCASE",
                        (email_value,),
                    ).fetchone()

                if account:
                    token = token_urlsafe(32)
                    token_digest = reset_token_hash(token)
                    now = datetime.now()
                    with database() as c:
                        c.execute(
                            "DELETE FROM password_reset_tokens WHERE user_id=?",
                            (account["id"],),
                        )
                        c.execute(
                            """
                            INSERT INTO password_reset_tokens
                            (user_id,token_hash,expires_at,created_at)
                            VALUES(?,?,?,?)
                            """,
                            (
                                account["id"],
                                token_digest,
                                (now + timedelta(minutes=30)).isoformat(),
                                now.isoformat(),
                            ),
                        )

                    reset_url = (
                        mail_settings["public_base"]
                        + url_for("reset_password", token=token)
                    )
                    try:
                        send_password_reset_email(email_value, reset_url)
                    except (OSError, smtplib.SMTPException, RuntimeError) as error:
                        app.logger.error(
                            "Unable to deliver password recovery email (%s)",
                            type(error).__name__,
                        )
                        with database() as c:
                            c.execute(
                                "DELETE FROM password_reset_tokens WHERE user_id=?",
                                (account["id"],),
                            )

                flash(
                    "If an account uses that email, a reset link will be sent. "
                    "If no email arrives, contact an administrator.",
                    "success",
                )

    try:
        recovery_available = password_email_settings() is not None
    except RuntimeError:
        recovery_available = False
    return render_template(
        "forgot_password.html",
        recovery_available=recovery_available,
        email_value=email_value,
        email_error=email_error,
    )


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if len(token) > 200:
        abort(404)
    token_digest = reset_token_hash(token)
    now = datetime.now().isoformat()
    with database() as c:
        reset_record = c.execute(
            """
            SELECT user_id FROM password_reset_tokens
            WHERE token_hash=? AND expires_at>?
            """,
            (token_digest, now),
        ).fetchone()

    if not reset_record:
        return (
            render_template("reset_password.html", valid_token=False),
            400,
        )

    field_errors = {}
    if request.method == "POST":
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")
        if len(password) < 8:
            field_errors["password"] = (
                "Password must contain at least 8 characters."
            )
            flash("Password must contain at least 8 characters.", "error")
        elif len(password) > 128:
            field_errors["password"] = "Password must not exceed 128 characters."
            flash("Password must not exceed 128 characters.", "error")
        elif not any(character.isupper() for character in password) or not any(
            character.isdigit() for character in password
        ):
            field_errors["password"] = (
                "Password must include an uppercase letter and a number."
            )
            flash("Password must include an uppercase letter and a number.", "error")
        elif password != confirmation:
            field_errors["confirm_password"] = (
                "Password and confirmation do not match."
            )
            flash("Password and confirmation do not match.", "error")
        else:
            with database() as c:
                c.execute("BEGIN IMMEDIATE")
                reset_record = c.execute(
                    """
                    SELECT user_id FROM password_reset_tokens
                    WHERE token_hash=? AND expires_at>?
                    """,
                    (token_digest, datetime.now().isoformat()),
                ).fetchone()
                if reset_record:
                    c.execute(
                        """
                        UPDATE users
                        SET password=?,password_reset_required=0,
                            auth_version=auth_version+1
                        WHERE id=?
                        """,
                        (generate_password_hash(password), reset_record["user_id"]),
                    )
                    c.execute(
                        """
                        DELETE FROM password_reset_tokens
                        WHERE user_id=? AND token_hash=?
                        """,
                        (reset_record["user_id"], token_digest),
                    )
            if not reset_record:
                return (
                    render_template("reset_password.html", valid_token=False),
                    400,
                )
            flash("Password reset complete. You can now log in.", "success")
            return redirect(url_for("login"))

    return render_template(
        "reset_password.html",
        valid_token=True,
        field_errors=field_errors,
    )


@app.route("/search")
def search():
    query = request.args.get("q", "").lower().strip()
    status_filter = request.args.get("status", "all").strip()
    category_filter = request.args.get("category", "all").strip()
    if status_filter not in {"all", *VALID_STATUSES}:
        status_filter = "all"
    if category_filter != "all" and category_filter not in CATEGORY_CHOICES:
        category_filter = "all"
    records = [
        record
        for record in published_items()
        if (
            not query
            or query
            in " ".join(
                str(record.get(key, ""))
                for key in (
                    "item_id",
                    "name",
                    "category",
                    "description",
                    "location",
                    "status",
                )
            ).lower()
        )
        and (status_filter == "all" or record["status"] == status_filter)
        and (category_filter == "all" or record["category"] == category_filter)
    ]
    return render_template(
        "home.html",
        records=decorate_contacts(records),
        query=query,
        category_choices=CATEGORY_CHOICES,
        category_filter=category_filter,
        status_filter=status_filter,
    )


@app.route("/add", methods=["GET", "POST"])
def add():
    current_user = user()
    if not current_user:
        flash("Log in first.", "error")
        return redirect(url_for("login"))
    form_values = {}
    field_errors = {}
    if request.method == "POST":
        record = prepare_item(request.form)
        form_values = record
        id_mode = request.form.get("item_id_mode", "manual").strip()
        record["item_id"] = (
            request.form.get("item_id", "").strip().upper()
            if id_mode == "manual"
            else ""
        )
        selected_category = request.form.get("category", "").strip()
        custom_category = request.form.get("category_other", "").strip()
        record["category"] = (
            custom_category if selected_category == "Other" else selected_category
        )
        text_keys = (
            "name",
            "category",
            "status",
            "description",
            "location",
            "date_reported",
        )
        normalized_contact = normalize_contact(record["contact"])
        if id_mode not in {"manual", "automatic"}:
            field_errors["item_id_mode"] = "Choose how to assign an item ID."
            flash("Choose whether to enter your own ID or generate one.", "error")
        elif id_mode == "manual" and not valid_item_id(record["item_id"]):
            field_errors["item_id"] = (
                "Use a unique ID with letters and numbers only; N/A is not allowed."
            )
            flash(
                "Item ID is required, must use letters and numbers only with no spaces, "
                "and cannot be N/A.",
                "error",
            )
        elif selected_category not in CATEGORY_CHOICES:
            field_errors["category"] = "Choose a valid item category."
            flash("Choose a valid item category.", "error")
        elif selected_category == "Other" and not custom_category:
            field_errors["category_other"] = "Specify the item category."
            flash("Specify the item category when choosing Other.", "error")
        elif selected_category == "Other" and len(custom_category) > 100:
            field_errors["category_other"] = "The specified category is too long."
            flash("The specified category is too long.", "error")
        elif not valid_text_fields(record, text_keys):
            field_errors.update(
                {
                    key: "This field is required."
                    for key in text_keys
                    if not record[key].strip()
                }
            )
            flash("Complete all fields.", "error")
        elif not normalized_contact:
            field_errors["contact"] = contact_error(record["contact"])
            flash(contact_error(record["contact"]), "error")
        elif not all(
            valid_item_text(record[key])
            for key in ("name", "description", "location")
        ):
            for key in ("name", "description", "location"):
                if not valid_item_text(record[key]):
                    field_errors[key] = "Remove unsupported control characters."
            flash(
                "Remove unsupported control characters from the item details.",
                "error",
            )
        elif record["status"] not in VALID_STATUSES:
            field_errors["status"] = "Choose Lost or Found."
            flash("Invalid item status.", "error")
        elif not valid_report_date(record["date_reported"]):
            field_errors["date_reported"] = "Enter a valid date that is not in the future."
            flash("Date lost or found must be a valid date that is not in the future.", "error")
        elif (
            len(record["name"]) > 150
            or len(record["location"]) > 200
            or len(record["description"]) > 2000
        ):
            if len(record["name"]) > 150:
                field_errors["name"] = "Item name must be 150 characters or fewer."
            if len(record["location"]) > 200:
                field_errors["location"] = "Location must be 200 characters or fewer."
            if len(record["description"]) > 2000:
                field_errors["description"] = (
                    "Description must be 2,000 characters or fewer."
                )
            flash("Item name, location, or description is too long.", "error")
        elif id_mode == "manual" and item_id_exists(record["item_id"]):
            field_errors["item_id"] = "This item ID is already in use."
            flash("Item ID already exists.", "error")
        else:
            record["contact"] = normalized_contact
            if id_mode == "automatic":
                record["item_id"] = generate_item_id()
            try:
                record["image_path"] = save_item_image(request.files.get("photo"))
            except ValueError as error:
                field_errors["photo"] = str(error)
                flash(str(error), "error")
                return render_template(
                    "add.html",
                    category_choices=CATEGORY_CHOICES,
                    selected_category=selected_category,
                    custom_category=custom_category,
                    id_mode=id_mode,
                    item_id_value=record["item_id"],
                    form_values=form_values,
                    field_errors=field_errors,
                )
            moderation_status = (
                "Approved" if current_user["role"] == "admin" else "Pending"
            )
            record.update(
                owner_id=current_user["id"],
                created_at=datetime.now().isoformat(),
                moderation_status=moderation_status,
            )
            try:
                with database() as c:
                    c.execute(
                        """
                        INSERT INTO items
                        (item_id,name,category,status,description,location,
                         date_reported,contact,owner_id,created_at,image_path,
                         moderation_status)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            record["item_id"],
                            record["name"],
                            record["category"],
                            record["status"],
                            record["description"],
                            record["location"],
                            record["date_reported"],
                            record["contact"],
                            record["owner_id"],
                            record["created_at"],
                            record["image_path"],
                            record["moderation_status"],
                        ),
                    )
            except sqlite3.IntegrityError:
                remove_item_image(record["image_path"])
                if item_id_exists(record["item_id"]):
                    field_errors["item_id"] = "This item ID is already in use."
                    flash(
                        "Item ID already exists."
                        if id_mode == "manual"
                        else "Unable to generate a unique item ID. Please try again.",
                        "error",
                    )
                    return render_template(
                        "add.html",
                        category_choices=CATEGORY_CHOICES,
                        selected_category=selected_category,
                        custom_category=custom_category,
                        id_mode=id_mode,
                        item_id_value=record["item_id"],
                        form_values=form_values,
                        field_errors=field_errors,
                    )
                raise
            except Exception:
                remove_item_image(record["image_path"])
                raise
            items.insert(record["item_id"], record)
            if moderation_status == "Approved":
                if match(record):
                    flash(
                        f"Report saved as {record['item_id']}; possible matches checked.",
                        "success",
                    )
                else:
                    flash(
                        f"Report {record['item_id']} was saved, but automatic matching "
                        "could not run. Please ask an administrator to review it.",
                        "error",
                    )
            else:
                flash(
                    f"Report {record['item_id']} submitted for admin review. It will appear after approval.",
                    "success",
                )
            return redirect(url_for("index"))
    return render_template(
        "add.html",
        form_values=form_values,
        field_errors=field_errors,
        category_choices=CATEGORY_CHOICES,
        selected_category=(
            request.form.get("category", "").strip()
            if request.method == "POST"
            else ""
        ),
        custom_category=(
            request.form.get("category_other", "").strip()
            if request.method == "POST"
            else ""
        ),
        id_mode=(
            request.form.get("item_id_mode", "manual").strip()
            if request.method == "POST"
            else "manual"
        ),
        item_id_value=(
            request.form.get("item_id", "").strip()
            if request.method == "POST"
            else ""
        ),
    )


@app.route("/edit/<iid>", methods=["GET", "POST"])
def edit(iid):
    current_user = user()
    record = item_by_id(iid)
    if not current_user:
        return redirect(url_for("login"))
    if current_user["role"] != "admin":
        abort(403)
    if not record:
        abort(404)
    selected_category = (
        record["category"]
        if record["category"] in ITEM_CATEGORIES
        else "Other"
    )
    custom_category = (
        record["category"]
        if selected_category == "Other"
        else ""
    )
    field_errors = {}
    if request.method == "POST":
        candidate = dict(record)
        selected_category = request.form.get("category", "").strip()
        custom_category = request.form.get("category_other", "").strip()
        candidate["category"] = (
            custom_category
            if selected_category == "Other"
            else selected_category
        )
        for key in (
            "name",
            "status",
            "description",
            "location",
            "date_reported",
            "contact",
        ):
            candidate[key] = request.form.get(key, "").strip()
        normalized_contact = normalize_contact(candidate["contact"])
        if selected_category not in CATEGORY_CHOICES:
            field_errors["category"] = "Choose a valid item category."
            flash("Choose a valid item category.", "error")
        elif selected_category == "Other" and not custom_category:
            field_errors["category_other"] = "Specify the item category."
            flash("Specify the item category when choosing Other.", "error")
        elif selected_category == "Other" and len(custom_category) > 100:
            field_errors["category_other"] = "The specified category is too long."
            flash("The specified category is too long.", "error")
        elif not valid_text_fields(
            candidate,
            ("name", "category", "status", "description", "location", "date_reported"),
        ):
            required_keys = (
                "name",
                "category",
                "status",
                "description",
                "location",
                "date_reported",
            )
            field_errors.update(
                {
                    key: "This field is required."
                    for key in required_keys
                    if not candidate[key].strip()
                }
            )
            flash("Complete all fields.", "error")
        elif not normalized_contact:
            field_errors["contact"] = contact_error(candidate["contact"])
            flash(contact_error(candidate["contact"]), "error")
        elif not all(
            valid_item_text(candidate[key])
            for key in ("name", "description", "location")
        ):
            for key in ("name", "description", "location"):
                if not valid_item_text(candidate[key]):
                    field_errors[key] = "Remove unsupported control characters."
            flash(
                "Remove unsupported control characters from the item details.",
                "error",
            )
        elif candidate["status"] not in VALID_STATUSES:
            field_errors["status"] = "Choose a valid report type."
            flash("Invalid item status.", "error")
        elif not valid_report_date(candidate["date_reported"]):
            field_errors["date_reported"] = "Enter a valid date that is not in the future."
            flash("Date lost or found must be a valid date that is not in the future.", "error")
        elif (
            len(candidate["name"]) > 150
            or len(candidate["location"]) > 200
            or len(candidate["description"]) > 2000
        ):
            if len(candidate["name"]) > 150:
                field_errors["name"] = "Item name must be 150 characters or fewer."
            if len(candidate["location"]) > 200:
                field_errors["location"] = "Location must be 200 characters or fewer."
            if len(candidate["description"]) > 2000:
                field_errors["description"] = (
                    "Description must be 2,000 characters or fewer."
                )
            flash("Item name, location, or description is too long.", "error")
        else:
            candidate["contact"] = normalized_contact
            old_image_path = record.get("image_path")
            remove_photo = request.form.get("remove_photo") == "yes"
            try:
                uploaded_path = save_item_image(request.files.get("photo"))
            except ValueError as error:
                field_errors["photo"] = str(error)
                flash(str(error), "error")
                return render_template(
                    "edit.html",
                    r=candidate,
                    category_choices=CATEGORY_CHOICES,
                    selected_category=selected_category,
                    custom_category=custom_category,
                    field_errors=field_errors,
                )
            candidate["image_path"] = (
                uploaded_path
                if uploaded_path
                else (None if remove_photo else old_image_path)
            )
            try:
                save(candidate)
            except Exception:
                remove_item_image(uploaded_path)
                raise
            if old_image_path != candidate["image_path"]:
                remove_item_image(old_image_path)
            flash("Item updated.", "success")
            return redirect(url_for("index"))
    return render_template(
        "edit.html",
        r=candidate if request.method == "POST" else record,
        category_choices=CATEGORY_CHOICES,
        selected_category=selected_category,
        custom_category=custom_category,
        field_errors=field_errors,
    )


@app.route("/delete/<iid>", methods=["POST"])
def delete(iid):
    current_user = user()
    record = item_by_id(iid)
    if not current_user:
        return redirect(url_for("login"))
    if current_user["role"] != "admin":
        abort(403)
    if not record:
        abort(404)
    with database() as c:
        has_claims = c.execute(
            "SELECT 1 FROM claims WHERE item_id=? LIMIT 1",
            (iid,),
        ).fetchone()
        has_collected_approval = c.execute(
            """
            SELECT 1 FROM claims
            WHERE item_id=? AND status='Approved' AND collected_at IS NOT NULL
            LIMIT 1
            """,
            (iid,),
        ).fetchone()
    if has_claims and not has_collected_approval:
        flash(
            "This report has claim history. An approved claim must be marked collected before deletion.",
            "error",
        )
        return redirect(url_for("admin") + "#claims")
    delete_item(iid)
    flash("Deleted.", "success")
    return_anchor = (
        "#found-handoffs"
        if request.form.get("return_to") == "found-handoffs"
        else "#reports"
    )
    return redirect(url_for("admin") + return_anchor)


@app.route("/notifications")
def notifications():
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))
    current_filter = request.args.get("filter", "all")
    if current_filter not in {"all", "unread", "read"}:
        abort(400, "Invalid notification filter")

    with database() as c:
        counts = c.execute(
            """
            SELECT COUNT(*) AS total_count,
                   COALESCE(SUM(CASE WHEN seen=0 THEN 1 ELSE 0 END),0) AS unread_count,
                   COALESCE(SUM(CASE WHEN seen=1 THEN 1 ELSE 0 END),0) AS read_count
            FROM notifications
            WHERE user_id=?
            """,
            (current_user["id"],),
        ).fetchone()
        query = "SELECT * FROM notifications WHERE user_id=?"
        parameters = [current_user["id"]]
        if current_filter == "unread":
            query += " AND seen=0"
        elif current_filter == "read":
            query += " AND seen=1"
        query += " ORDER BY id DESC"
        rows = c.execute(
            query,
            parameters,
        ).fetchall()
    return render_template(
        "notifications.html",
        rows=rows,
        counts=counts,
        current_filter=current_filter,
    )


@app.route("/notifications/<int:notification_id>/read", methods=["POST"])
def mark_notification_read(notification_id):
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))
    current_filter = request.form.get("filter", "all")
    if current_filter not in {"all", "unread", "read"}:
        abort(400, "Invalid notification filter")
    with database() as c:
        cursor = c.execute(
            "UPDATE notifications SET seen=1 WHERE id=? AND user_id=?",
            (notification_id, current_user["id"]),
        )
        if cursor.rowcount == 0:
            abort(404)
    flash("Notification marked as read.", "success")
    return redirect(url_for("notifications", filter=current_filter))


@app.route("/notifications/read-all", methods=["POST"])
def mark_all_notifications_read():
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))
    current_filter = request.form.get("filter", "all")
    if current_filter not in {"all", "unread", "read"}:
        abort(400, "Invalid notification filter")
    with database() as c:
        c.execute(
            "UPDATE notifications SET seen=1 WHERE user_id=? AND seen=0",
            (current_user["id"],),
        )
    flash("All notifications marked as read.", "success")
    return redirect(url_for("notifications", filter=current_filter))


@app.route("/notifications/<int:notification_id>/clear", methods=["POST"])
def clear_notification(notification_id):
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))
    current_filter = request.form.get("filter", "all")
    if current_filter not in {"all", "unread", "read"}:
        abort(400, "Invalid notification filter")
    with database() as c:
        cursor = c.execute(
            "DELETE FROM notifications WHERE id=? AND user_id=?",
            (notification_id, current_user["id"]),
        )
        if cursor.rowcount == 0:
            abort(404)
    flash("Notification cleared.", "success")
    return redirect(url_for("notifications", filter=current_filter))


@app.route("/notifications/clear", methods=["POST"])
def clear_all_notifications():
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))
    current_filter = request.form.get("filter", "all")
    if current_filter not in {"all", "unread", "read"}:
        abort(400, "Invalid notification filter")
    with database() as c:
        c.execute(
            "DELETE FROM notifications WHERE user_id=?",
            (current_user["id"],),
        )
    flash("All notifications cleared.", "success")
    return redirect(url_for("notifications", filter=current_filter))


@app.route("/claim/<iid>", methods=["POST"])
def claim(iid):
    current_user = user()
    record = item_by_id(iid)
    message = request.form.get("message", "").strip()
    if not current_user:
        return redirect(url_for("login"))
    if not record:
        abort(404)
    if (
        record.get("moderation_status") != "Approved"
        or record["status"] != "Found"
        or current_user["role"] != "student"
        or record.get("owner_id") == current_user["id"]
    ):
        flash("Cannot submit claim; check item and claim details.", "error")
        return redirect(url_for("index"))

    def render_claim_error(message_error=None, proof_error=None):
        decorated_record = dict(record)
        decorated_record["can_view_contact"] = can_view_contact(
            record,
            current_user,
        )
        return render_template(
            "item_detail.html",
            record=decorated_record,
            current_user=current_user,
            possible_matches=possible_matches(record),
            claim_values={"message": message},
            claim_errors={
                "message": message_error,
                "proof_image": proof_error,
            },
        )

    if not message:
        message_error = "Enter claim details."
        flash(message_error, "error")
        return render_claim_error(message_error=message_error)
    if len(message) > 1000:
        message_error = "Claim details must be 1,000 characters or fewer."
        flash(message_error, "error")
        return render_claim_error(message_error=message_error)

    try:
        proof_image_path = save_claim_proof_image(
            request.files.get("proof_image")
        )
    except ValueError as error:
        flash(str(error), "error")
        return render_claim_error(proof_error=str(error))
    if not proof_image_path:
        message_error = "Upload a proof photo before submitting your claim."
        flash(message_error, "error")
        return render_claim_error(proof_error=message_error)

    old_proof_path = None
    duplicate_claim = False
    try:
        with database() as c:
            existing_claim = c.execute(
                """
                SELECT id,status,proof_image_path FROM claims
                WHERE item_id=? AND user_id=?
                """,
                (iid, current_user["id"]),
            ).fetchone()
            if existing_claim and existing_claim["status"] != "Rejected":
                duplicate_claim = True
            elif existing_claim:
                old_proof_path = existing_claim["proof_image_path"]
                c.execute(
                    """
                    UPDATE claims
                    SET message=?,proof_image_path=?,pickup_location=NULL,
                        status='Pending'
                    WHERE id=?
                    """,
                    (message, proof_image_path, existing_claim["id"]),
                )
            else:
                c.execute(
                    """
                    INSERT INTO claims
                    (item_id,user_id,message,proof_image_path)
                    VALUES(?,?,?,?)
                    """,
                    (iid, current_user["id"], message, proof_image_path),
                )
    except sqlite3.IntegrityError:
        remove_claim_proof_image(proof_image_path)
        message_error = "You have already submitted a claim for this item."
        flash(message_error, "error")
        return render_claim_error(message_error=message_error)
    except sqlite3.Error:
        remove_claim_proof_image(proof_image_path)
        raise

    if duplicate_claim:
        remove_claim_proof_image(proof_image_path)
        message_error = "You have already submitted a claim for this item."
        flash(message_error, "error")
        return render_claim_error(message_error=message_error)

    remove_claim_proof_image(old_proof_path)
    notify(
        record.get("owner_id"),
        f"Claim request submitted for {iid}; admin will review.",
        iid,
    )
    flash("Claim sent for admin review with proof photo.", "success")
    return redirect(url_for("index"))


@app.route("/admin")
def admin():
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))
    if current_user["role"] != "admin":
        abort(403)
    claim_filter = request.args.get("claim_status", "all")
    if claim_filter not in {"all", "Pending", "Approved", "Rejected", "Collected"}:
        claim_filter = "all"
    item_filter = request.args.get("item_status", "all")
    if item_filter not in {"all", *VALID_STATUSES}:
        item_filter = "all"
    item_query = request.args.get("q", "").strip()

    with database() as c:
        claim_total = c.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        claim_status_counts = {
            "all": claim_total,
            "Pending": 0,
            "Approved": 0,
            "Rejected": 0,
            "Collected": 0,
        }
        for row in c.execute(
            "SELECT status,COUNT(*) AS amount FROM claims GROUP BY status"
        ).fetchall():
            claim_status_counts[row["status"]] = row["amount"]
        claim_status_counts["Collected"] = c.execute(
            """
            SELECT COUNT(*) FROM claims
            WHERE status='Approved' AND collected_at IS NOT NULL
            """
        ).fetchone()[0]
        pending_claims = claim_status_counts["Pending"]
        claim_sql = """
            SELECT claims.*, users.username, items.name AS item_name,
                   items.image_path, items.location AS item_location,
                   items.status AS item_status
            FROM claims
            JOIN users ON users.id=claims.user_id
            LEFT JOIN items ON items.item_id=claims.item_id
        """
        claim_parameters = ()
        if claim_filter == "Collected":
            claim_sql += (
                " WHERE claims.status='Approved' AND claims.collected_at IS NOT NULL"
            )
        elif claim_filter != "all":
            claim_sql += " WHERE claims.status=?"
            claim_parameters = (claim_filter,)
        claim_sql += " ORDER BY claims.id DESC"
        claim_rows = c.execute(claim_sql, claim_parameters).fetchall()
        claims = []
        for claim in claim_rows:
            row = dict(claim)
            proof_path = row["proof_image_path"]
            row["proof_available"] = claim_proof_file(proof_path) is not None
            claims.append(row)
        users = c.execute(
            """
            SELECT id,username,role,email,user_type,password_reset_required
            FROM users ORDER BY username
            """
        ).fetchall()
        found_handoffs = c.execute(
            """
            SELECT found_reports.*, items.name AS item_name,
                   users.username AS finder_username
            FROM found_reports
            JOIN items ON items.item_id=found_reports.item_id
            JOIN users ON users.id=found_reports.finder_id
            ORDER BY found_reports.created_at DESC
            """
        ).fetchall()
        match_notifications = c.execute(
            """
            SELECT match_notifications.*,lost.name AS lost_name,
                   found.name AS found_name
            FROM match_notifications
            JOIN items AS lost
                ON lost.item_id=match_notifications.lost_item_id
            JOIN items AS found
                ON found.item_id=match_notifications.found_item_id
            ORDER BY match_notifications.created_at DESC,
                     match_notifications.match_score DESC
            LIMIT 100
            """
        ).fetchall()

        owner_names = {
            row["item_id"]: row["username"]
            for row in c.execute(
                """
                SELECT items.item_id, users.username
                FROM items JOIN users ON users.id=items.owner_id
                """
            ).fetchall()
        }

    all_records = all_items()
    all_records.sort(key=lambda record: record.get("created_at", ""), reverse=True)
    for record in all_records:
        record["owner_name"] = owner_names.get(record["item_id"], "Unknown")
    pending_reports = [
        record
        for record in all_records
        if record.get("moderation_status") == "Pending"
    ]
    filtered_records = [
        record
        for record in all_records
        if (item_filter == "all" or record["status"] == item_filter)
        and (
            not item_query
            or item_query.lower()
            in " ".join(
                str(record.get(key, ""))
                for key in ("item_id", "name", "category", "location", "owner_name")
            ).lower()
        )
    ]
    stats = {
        "pending_claims": pending_claims,
        "pending_reports": len(pending_reports),
        "total_items": len(all_records),
        "lost_items": sum(record["status"] == "Lost" for record in all_records),
        "found_items": sum(record["status"] == "Found" for record in all_records),
        "claimed_items": sum(record["status"] == "Claimed" for record in all_records),
        "total_users": len(users),
        "total_students": sum(
            account["role"] == "student" and account["user_type"] == "Student"
            for account in users
        ),
        "photos": sum(bool(record.get("image_path")) for record in all_records),
    }
    return render_template(
        "admin.html",
        records=filtered_records,
        pending_reports=pending_reports,
        claims=claims,
        users=users,
        stats=stats,
        claim_total=claim_total,
        claim_filter=claim_filter,
        claim_status_counts=claim_status_counts,
        item_filter=item_filter,
        item_query=item_query,
        found_handoffs=found_handoffs,
        match_notifications=match_notifications,
        current_user=current_user,
    )


@app.route("/admin/report/<iid>/<decision>", methods=["POST"])
def review_report(iid, decision):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)

    decisions = {"approve": "Approved", "reject": "Rejected"}
    if decision not in decisions:
        abort(404)
    record = item_by_id(iid)
    if not record:
        abort(404)
    if record.get("moderation_status") != "Pending":
        flash("This report has already been reviewed.", "error")
        return redirect(url_for("admin") + "#report-review")

    moderation_status = decisions[decision]
    with database() as c:
        cursor = c.execute(
            """
            UPDATE items SET moderation_status=?
            WHERE item_id=? AND moderation_status='Pending'
            """,
            (moderation_status, iid),
        )
    if cursor.rowcount != 1:
        load()
        flash("This report has already been reviewed.", "error")
        return redirect(url_for("admin") + "#report-review")

    updated_record = dict(record)
    updated_record["moderation_status"] = moderation_status
    items.insert(iid, updated_record)
    if moderation_status == "Approved":
        matching_succeeded = match(updated_record)
        notify(
            updated_record.get("owner_id"),
            f"Your report {iid} was approved and is now visible.",
            iid,
        )
        flash(
            "Report approved and published."
            if matching_succeeded
            else "Report approved and published, but automatic matching could not run.",
            "success" if matching_succeeded else "error",
        )
    else:
        notify(
            updated_record.get("owner_id"),
            f"Your report {iid} was rejected and will not be published.",
            iid,
        )
        flash("Report rejected and kept hidden.", "success")
    return redirect(url_for("admin") + "#report-review")


@app.route("/admin/match-notification/<int:notification_id>/retry", methods=["POST"])
def retry_match_notification_email(notification_id):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    with database() as c:
        cursor = c.execute(
            """
            UPDATE match_notifications
            SET email_status='pending',email_error=NULL
            WHERE id=? AND email_status='failed'
              AND review_status!='Dismissed'
            """,
            (notification_id,),
        )
    if cursor.rowcount != 1:
        flash("Only failed match emails can be retried.", "error")
    else:
        flash("Match email queued for retry.", "success")
    return redirect(url_for("admin") + "#possible-matches")


@app.route(
    "/admin/match-notification/<int:notification_id>/<decision>",
    methods=["POST"],
)
def review_match_notification(notification_id, decision):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    review_statuses = {"confirm": "Confirmed", "dismiss": "Dismissed"}
    if decision not in review_statuses:
        abort(404)
    with database() as c:
        row = c.execute(
            "SELECT review_status,email_status FROM match_notifications WHERE id=?",
            (notification_id,),
        ).fetchone()
        if not row:
            abort(404)
        if row["review_status"] != "Pending":
            flash("This possible match has already been reviewed.", "error")
            return redirect(url_for("admin") + "#possible-matches")
        if decision == "dismiss":
            c.execute(
                """
                UPDATE match_notifications
                SET review_status='Dismissed',
                    email_status=CASE
                        WHEN email_status IN ('pending','failed') THEN 'dismissed'
                        ELSE email_status
                    END
                WHERE id=?
                """,
                (notification_id,),
            )
        else:
            c.execute(
                "UPDATE match_notifications SET review_status='Confirmed' WHERE id=?",
                (notification_id,),
            )
    flash(
        "Possible match confirmed for review."
        if decision == "confirm"
        else "Possible match dismissed.",
        "success",
    )
    return redirect(url_for("admin") + "#possible-matches")


@app.route("/admin/item/<iid>/claimed", methods=["POST"])
def mark_claimed(iid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)

    with database() as c:
        item = c.execute(
            "SELECT owner_id,status,moderation_status FROM items WHERE item_id=?",
            (iid,),
        ).fetchone()
        if not item:
            abort(404)
        if item["moderation_status"] != "Approved":
            flash("Approve this report before changing its item status.", "error")
            return redirect(url_for("admin") + "#report-review")
        if item["status"] == "Claimed":
            flash("This item is already marked as claimed.", "success")
            return redirect(url_for("admin") + "#reports")

        pending_claims = c.execute(
            "SELECT user_id FROM claims WHERE item_id=? AND status='Pending'",
            (iid,),
        ).fetchall()
        c.execute(
            "UPDATE items SET status='Claimed' WHERE item_id=?",
            (iid,),
        )
        c.execute(
            "UPDATE claims SET status='Rejected' WHERE item_id=? AND status='Pending'",
            (iid,),
        )

        created = datetime.now().isoformat(timespec="seconds")
        recipients = []
        if item["owner_id"]:
            recipients.append(
                (item["owner_id"], f"An administrator marked item {iid} as claimed.")
            )
        recipients.extend(
            (
                claim["user_id"],
                f"Your pending claim for {iid} was closed because the item was marked as claimed.",
            )
            for claim in pending_claims
        )
        for user_id, message in recipients:
            c.execute(
                """
                INSERT INTO notifications(user_id,message,item_id,created)
                VALUES(?,?,?,?)
                """,
                (user_id, message, iid, created),
            )

    record = item_by_id(iid)
    if record:
        record["status"] = "Claimed"
        items.insert(iid, record)
    flash("Item marked as claimed.", "success")
    return redirect(url_for("admin") + "#reports")


@app.route("/item/<iid>/found", methods=["GET", "POST"])
def mark_found(iid):
    current_user = user()
    if not current_user:
        return redirect(url_for("login"))

    record = item_by_id(iid)
    if not record:
        abort(404)
    if record.get("moderation_status") != "Approved":
        abort(404)
    if current_user["role"] == "student":
        if record["status"] != "Lost":
            flash("Only lost items can be reported as found.", "error")
            return redirect(url_for("index"))
        if request.method == "GET":
            return render_template(
                "found_item.html",
                record=record,
                field_errors={},
            )

        finder_name = request.form.get("finder_name", "").strip()
        contact_number = request.form.get("contact_number", "").strip()
        pickup_location = request.form.get("pickup_location", "").strip()
        field_errors = {}
        if (
            not finder_name
            or len(finder_name) > 100
            or not pickup_location
            or len(pickup_location) > 200
        ):
            if not finder_name or len(finder_name) > 100:
                field_errors["finder_name"] = "Enter your name (up to 100 characters)."
            if not pickup_location or len(pickup_location) > 200:
                field_errors["pickup_location"] = (
                    "Enter a pickup location (up to 200 characters)."
                )
            flash(
                "Enter your name and a pickup location (up to 200 characters).",
                "error",
            )
            return render_template(
                "found_item.html",
                record=record,
                finder_name=finder_name,
                contact_number=contact_number,
                pickup_location=pickup_location,
                field_errors=field_errors,
            )
        normalized_contact = normalize_contact(contact_number)
        if not normalized_contact:
            field_errors["contact_number"] = contact_error(contact_number)
            flash(contact_error(contact_number), "error")
            return render_template(
                "found_item.html",
                record=record,
                finder_name=finder_name,
                contact_number=contact_number,
                pickup_location=pickup_location,
                field_errors=field_errors,
            )
        contact_number = normalized_contact

        created_at = datetime.now().isoformat(timespec="seconds")
        with database() as c:
            current_status = c.execute(
                "SELECT status FROM items WHERE item_id=?",
                (iid,),
            ).fetchone()
            if not current_status or current_status["status"] != "Lost":
                flash("This item has already been marked as found.", "error")
                return redirect(url_for("index"))
            c.execute("UPDATE items SET status='Found' WHERE item_id=?", (iid,))
            c.execute(
                """
                INSERT INTO found_reports
                (item_id,finder_id,finder_name,contact_number,pickup_location,created_at)
                VALUES(?,?,?,?,?,?)
                """,
                (
                    iid,
                    current_user["id"],
                    finder_name,
                    contact_number,
                    pickup_location,
                    created_at,
                ),
            )
            admin_ids = [
                row["id"]
                for row in c.execute(
                    "SELECT id FROM users WHERE role='admin'"
                ).fetchall()
            ]
            c.executemany(
                """
                INSERT INTO notifications(user_id,message,item_id,created)
                VALUES(?,?,?,?)
                """,
                [
                    (
                        admin_id,
                        f"New found-item handoff for {iid}; review the finder and pickup details.",
                        iid,
                        created_at,
                    )
                    for admin_id in admin_ids
                ],
            )
            if record.get("owner_id") != current_user["id"]:
                c.execute(
                    """
                    INSERT INTO notifications(user_id,message,item_id,created)
                    VALUES(?,?,?,?)
                    """,
                    (
                        record["owner_id"],
                        f"Another student marked item {iid} as found.",
                        iid,
                        created_at,
                    ),
                )

        updated_record = dict(record)
        updated_record["status"] = "Found"
        items.insert(iid, updated_record)
        matching_succeeded = match(updated_record)
        flash(
            "Finder and pickup details sent to the administrator."
            if matching_succeeded
            else "Finder and pickup details were sent, but automatic matching "
            "could not run.",
            "success" if matching_succeeded else "error",
        )
        return redirect(url_for("index"))

    if request.method == "GET":
        return redirect(url_for("admin") + "#reports")

    if record["status"] == "Found":
        flash("This item is already marked as found.", "success")
    elif record["status"] != "Lost":
        flash("Only lost items can be marked as found.", "error")
    else:
        updated_record = dict(record)
        updated_record["status"] = "Found"
        save(updated_record)
        matching_succeeded = match(updated_record)
        if current_user["role"] == "admin":
            notify(
                record.get("owner_id"),
                f"An administrator marked item {iid} as found.",
                iid,
            )
        flash(
            "Item marked as found."
            if matching_succeeded
            else "Item marked as found, but automatic matching could not run.",
            "success" if matching_succeeded else "error",
        )

    return redirect(url_for("admin") if current_user["role"] == "admin" else url_for("index"))


@app.route("/admin/user/<int:uid>/reset-password", methods=["POST"])
def admin_reset_student_password(uid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)

    temporary_password = token_urlsafe(12)
    with database() as c:
        account = c.execute(
            "SELECT id,username FROM users WHERE id=? AND role='student'",
            (uid,),
        ).fetchone()
        if not account:
            abort(404)
        c.execute(
            """
            UPDATE users
            SET password=?,password_reset_required=1,
                auth_version=auth_version+1
            WHERE id=? AND role='student'
            """,
            (generate_password_hash(temporary_password), uid),
        )
        c.execute(
            "DELETE FROM password_reset_tokens WHERE user_id=?",
            (uid,),
        )

    return render_template(
        "temporary_password.html",
        username=account["username"],
        temporary_password=temporary_password,
    )


@app.route("/admin/user/<int:uid>/delete", methods=["POST"])
def admin_delete_user(uid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    if current_user["id"] == uid:
        flash("You cannot remove your own administrator account.", "error")
        return redirect(url_for("admin") + "#accounts")

    with database() as c:
        c.execute("BEGIN IMMEDIATE")
        account = c.execute(
            "SELECT id,username,role FROM users WHERE id=?",
            (uid,),
        ).fetchone()
        if not account:
            abort(404)
        if account["role"] == "admin":
            admin_count = c.execute(
                "SELECT COUNT(*) FROM users WHERE role='admin'"
            ).fetchone()[0]
            if admin_count <= 1:
                flash("The last administrator account cannot be removed.", "error")
                return redirect(url_for("admin") + "#accounts")

        item_rows = c.execute(
            "SELECT item_id,image_path FROM items WHERE owner_id=?",
            (uid,),
        ).fetchall()
        item_ids = [row["item_id"] for row in item_rows]
        item_image_paths = [row["image_path"] for row in item_rows]
        claim_proof_paths = [
            row["proof_image_path"]
            for row in c.execute(
                """
                SELECT proof_image_path FROM claims
                WHERE user_id=? OR item_id IN (
                    SELECT item_id FROM items WHERE owner_id=?
                )
                """,
                (uid, uid),
            ).fetchall()
        ]
        c.execute("DELETE FROM users WHERE id=?", (uid,))

    for item_id in item_ids:
        items.delete(item_id)
    for image_path in item_image_paths:
        remove_item_image(image_path)
    for proof_path in claim_proof_paths:
        remove_claim_proof_image(proof_path)
    flash(
        f"Removed account {account['username']} and its associated reports and claims.",
        "success",
    )
    return redirect(url_for("admin") + "#accounts")


def claim_queue_redirect(claim_filter="all"):
    if claim_filter not in {"all", "Pending", "Approved", "Rejected", "Collected"}:
        claim_filter = "all"
    return redirect(url_for("admin", claim_status=claim_filter) + "#claims")


@app.route("/admin/claim/<int:cid>/<decision>", methods=["POST"])
def review(cid, decision):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    if decision not in ("Approved", "Rejected"):
        abort(400)
    claim_filter = request.form.get("claim_status", "all")

    pickup_location = request.form.get("pickup_location", "").strip()
    notification_rows = []
    item_id = None
    with database() as c:
        claim = c.execute(
            """
            SELECT claims.*, items.status AS item_status,
                   items.owner_id AS item_owner_id,
                   items.moderation_status AS item_moderation_status
            FROM claims
            JOIN items ON items.item_id=claims.item_id
            WHERE claims.id=?
            """,
            (cid,),
        ).fetchone()
        if not claim:
            flash("Claim request not found.", "error")
            return claim_queue_redirect(claim_filter)
        if claim["status"] != "Pending":
            flash("This claim has already been reviewed.", "error")
            return claim_queue_redirect(claim_filter)
        if (
            decision == "Approved"
            and claim["item_moderation_status"] != "Approved"
        ):
            flash("Approve the item report before approving its claim.", "error")
            return claim_queue_redirect(claim_filter)
        if decision == "Approved" and claim["item_status"] != "Found":
            flash("This item is no longer available for claims.", "error")
            return claim_queue_redirect(claim_filter)
        if decision == "Approved":
            proof_path = claim["proof_image_path"]
            if not claim_proof_file(proof_path):
                flash("A valid proof photo is required before approving this claim.", "error")
                return claim_queue_redirect(claim_filter)
            if not pickup_location or len(pickup_location) > 200:
                flash("Enter a pickup location of 1 to 200 characters.", "error")
                return claim_queue_redirect(claim_filter)

        item_id = claim["item_id"]
        created = datetime.now().isoformat(timespec="seconds")
        if decision == "Approved":
            other_pending_claims = c.execute(
                """
                SELECT user_id FROM claims
                WHERE item_id=? AND status='Pending' AND id<>?
                """,
                (item_id, cid),
            ).fetchall()
            c.execute(
                """
                UPDATE claims SET status='Approved',pickup_location=?
                WHERE id=?
                """,
                (pickup_location, cid),
            )
            c.execute(
                """
                UPDATE claims SET status='Rejected'
                WHERE item_id=? AND status='Pending' AND id<>?
                """,
                (item_id, cid),
            )
            c.execute(
                "UPDATE items SET status='Claimed' WHERE item_id=?",
                (item_id,),
            )
            notification_rows.append(
                (
                    claim["user_id"],
                    f"Your claim for {item_id} was approved. Pick it up at: {pickup_location}.",
                    item_id,
                    created,
                )
            )
            if claim["item_owner_id"] != claim["user_id"]:
                notification_rows.append(
                    (
                        claim["item_owner_id"],
                        f"A claim for your item {item_id} was approved. Pickup location: {pickup_location}.",
                        item_id,
                        created,
                    )
                )
            notification_rows.extend(
                (
                    other_claim["user_id"],
                    f"Your pending claim for {item_id} was closed because another claim was approved.",
                    item_id,
                    created,
                )
                for other_claim in other_pending_claims
            )
        else:
            c.execute(
                "UPDATE claims SET status='Rejected' WHERE id=?",
                (cid,),
            )
            notification_rows.append(
                (
                    claim["user_id"],
                    f"Your claim for {item_id} was rejected.",
                    item_id,
                    created,
                )
            )

        c.executemany(
            """
            INSERT INTO notifications(user_id,message,item_id,created)
            VALUES(?,?,?,?)
            """,
            notification_rows,
        )

    if decision == "Approved":
        record = item_by_id(item_id)
        if record:
            record["status"] = "Claimed"
            items.insert(item_id, record)
    flash(
        "Claim approved and item marked as claimed."
        if decision == "Approved"
        else (
            "Claim rejected. The item remains available for other students to claim."
            if claim["item_status"] == "Found"
            else "Claim rejected."
        ),
        "success",
    )
    return claim_queue_redirect(claim_filter)


@app.route("/admin/claim/<int:cid>/collected", methods=["POST"])
def mark_claim_collected(cid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    claim_filter = request.form.get("claim_status", "all")
    with database() as c:
        claim = c.execute(
            """
            SELECT claims.status,claims.collected_at,items.status AS item_status
            FROM claims
            LEFT JOIN items ON items.item_id=claims.item_id
            WHERE claims.id=?
            """,
            (cid,),
        ).fetchone()
        if not claim:
            abort(404)
        if claim["item_status"] is None:
            flash(
                "The item report no longer exists. Remove this stale claim request instead.",
                "error",
            )
            return claim_queue_redirect(claim_filter)
        if claim["status"] != "Approved" or claim["item_status"] != "Claimed":
            flash("Only an approved claim can be marked as collected.", "error")
            return claim_queue_redirect(claim_filter)
        if claim["collected_at"]:
            flash("This claim is already marked as collected.", "error")
            return claim_queue_redirect(claim_filter)
        cursor = c.execute(
            """
            UPDATE claims SET collected_at=?
            WHERE id=? AND status='Approved' AND collected_at IS NULL
            """,
            (datetime.now().isoformat(timespec="seconds"), cid),
        )
        if cursor.rowcount != 1:
            abort(409, "Claim collection status changed; reload the queue")
    flash("Item marked as collected. You can now delete the item report.", "success")
    return claim_queue_redirect(claim_filter)


@app.route("/admin/claim/<int:cid>/delete-item", methods=["POST"])
def delete_collected_claim_item(cid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    claim_filter = request.form.get("claim_status", "all")
    with database() as c:
        claim = c.execute(
            """
            SELECT item_id FROM claims
            WHERE id=? AND status='Approved' AND collected_at IS NOT NULL
            """,
            (cid,),
        ).fetchone()
    if not claim:
        abort(403)
    item_id = claim["item_id"]
    if not item_by_id(item_id):
        abort(404)
    delete_item(item_id)
    flash("Collected item report and claim history deleted.", "success")
    return claim_queue_redirect(claim_filter)


@app.route("/admin/claim/<int:cid>/clear-orphaned", methods=["POST"])
def clear_orphaned_claim(cid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    claim_filter = request.form.get("claim_status", "all")
    proof_path = None
    with database() as c:
        claim = c.execute(
            "SELECT item_id,proof_image_path FROM claims WHERE id=?",
            (cid,),
        ).fetchone()
        if not claim:
            abort(404)
        proof_path = claim["proof_image_path"]
        cursor = c.execute(
            """
            DELETE FROM claims
            WHERE id=? AND NOT EXISTS (
                SELECT 1 FROM items WHERE items.item_id=claims.item_id
            )
            """,
            (cid,),
        )
        if cursor.rowcount != 1:
            abort(409, "The item report exists; use the normal review flow")
    remove_claim_proof_image(proof_path)
    flash("Stale claim request cleared.", "success")
    return claim_queue_redirect(claim_filter)


@app.route("/admin/claim/<int:cid>/delete-rejected", methods=["POST"])
def delete_rejected_claim(cid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)
    claim_filter = request.form.get("claim_status", "all")
    with database() as c:
        claim = c.execute(
            """
            SELECT proof_image_path FROM claims
            WHERE id=? AND status='Rejected'
            """,
            (cid,),
        ).fetchone()
        if not claim:
            abort(404)
        cursor = c.execute(
            "DELETE FROM claims WHERE id=? AND status='Rejected'",
            (cid,),
        )
        if cursor.rowcount != 1:
            abort(409, "Claim status changed; reload the queue")
    remove_claim_proof_image(claim["proof_image_path"])
    flash("Rejected claim request deleted.", "success")
    return claim_queue_redirect(claim_filter)


@app.route("/admin/claim/<int:cid>/proof")
def claim_proof(cid):
    current_user = user()
    if not current_user or current_user["role"] != "admin":
        abort(403)

    with database() as c:
        claim = c.execute(
            "SELECT proof_image_path FROM claims WHERE id=?",
            (cid,),
        ).fetchone()
    if not claim or not claim["proof_image_path"]:
        abort(404)

    proof_file = claim_proof_file(claim["proof_image_path"])
    if not proof_file:
        abort(404)
    response = send_file(proof_file, mimetype="image/jpeg", conditional=True, max_age=0)
    response.headers["Cache-Control"] = "private, no-store"
    return response


init()
load()


if __name__ == "__main__":
    app.run(debug=DEBUG_MODE)
