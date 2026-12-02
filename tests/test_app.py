from io import BytesIO
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

os.environ["SECRET_KEY"] = "test-only-secret-key-never-use-outside-this-suite-2026"
os.environ["FLASK_DEBUG"] = "true"

import app as application
from PIL import Image
from werkzeug.security import check_password_hash


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        application.DB = Path(self.tempdir.name) / "campus.db"
        application.LEGACY_DATA = Path(self.tempdir.name) / "items.json"
        application.UPLOAD_FOLDER = Path(self.tempdir.name) / "uploads"
        application.CLAIM_PROOF_FOLDER = Path(self.tempdir.name) / "claim-proofs"
        application.init()
        application.load()
        application.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        self.client = application.app.test_client()

    def tearDown(self):
        self.tempdir.cleanup()

    def csrf(self):
        with self.client.session_transaction() as session:
            return session.setdefault("csrf_token", "test-csrf")

    def assume_user(self, user_id):
        with application.database() as connection:
            auth_version = connection.execute(
                "SELECT auth_version FROM users WHERE id=?",
                (user_id,),
            ).fetchone()["auth_version"]
        with self.client.session_transaction() as session:
            session["uid"] = user_id
            session["auth_version"] = auth_version

    def register(
        self,
        username="student",
        password="StrongPass123",
        email=None,
        user_type="Student",
        contact="09171234567",
    ):
        email = email or f"{username}@example.edu"
        return self.client.post(
            "/register",
            data={
                "csrf_token": self.csrf(),
                "username": username,
                "password": password,
                "email": email,
                "contact": contact,
                "user_type": user_type,
            },
        )

    def login(self, username="student", password="StrongPass123"):
        return self.client.post(
            "/login",
            data={
                "csrf_token": self.csrf(),
                "username": username,
                "password": password,
            },
        )

    def add_item(
        self,
        item_id="ITEM001",
        status="Found",
        photo=None,
        approved=True,
    ):
        data = {
            "csrf_token": self.csrf(),
            "item_id_mode": "manual",
            "item_id": item_id,
            "name": "Blue laptop",
            "category": "Electronics",
            "status": status,
            "description": "Blue laptop with campus sticker",
            "location": "Library",
            "date_reported": "2026-11-28",
            "contact": "09171234567",
        }
        if photo:
            data["photo"] = photo
        response = self.client.post(
            "/add",
            data=data,
            content_type="multipart/form-data" if photo else None,
        )
        if approved and response.status_code == 302:
            normalized_id = item_id.strip().upper()
            with application.database() as connection:
                connection.execute(
                    "UPDATE items SET moderation_status='Approved' WHERE item_id=?",
                    (normalized_id,),
                )
            record = application.items.search(normalized_id)
            if record:
                record["moderation_status"] = "Approved"
                application.items.update(normalized_id, record)
        return response

    def create_strong_match(self, verify_lost_email=True, descriptions=None):
        self.register("lostowner", email="lostowner@gmail.com")
        self.login("lostowner")
        self.add_item("LOST001", status="Lost")
        with application.database() as connection:
            connection.execute(
                "UPDATE users SET email_verified=? WHERE username='lostowner'",
                (int(verify_lost_email),),
            )

        with self.client.session_transaction() as session:
            session.clear()
        self.register("foundowner", email="foundowner@gmail.com")
        self.login("foundowner")
        self.add_item("FOUND001", status="Found")
        if descriptions:
            with application.database() as connection:
                for item_id, description in descriptions.items():
                    connection.execute(
                        "UPDATE items SET description=? WHERE item_id=?",
                        (description, item_id),
                    )
            application.load()
        application.match(application.item_by_id("FOUND001"))

    def latest_item_id(self):
        with self.client.session_transaction() as session:
            owner_id = session["uid"]
        with application.database() as connection:
            row = connection.execute(
                "SELECT item_id FROM items WHERE owner_id=? ORDER BY rowid DESC LIMIT 1",
                (owner_id,),
            ).fetchone()
        return row["item_id"]

    def submit_claim(self, item_id, message):
        proof = BytesIO()
        Image.new("RGB", (20, 12), color="navy").save(proof, format="PNG")
        proof.seek(0)
        return self.client.post(
            f"/claim/{item_id}",
            data={
                "csrf_token": self.csrf(),
                "message": message,
                "proof_image": (proof, "proof.png"),
            },
            content_type="multipart/form-data",
        )

    def test_registration_login_and_access_control(self):
        response = self.register()
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            contact = connection.execute(
                "SELECT contact FROM users WHERE username='student'"
            ).fetchone()["contact"]
        self.assertEqual(contact, "+639171234567")
        previous_csrf = self.csrf()
        with self.client.session_transaction() as session:
            session["pre_login_marker"] = "must be discarded"
        response = self.login()
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertNotIn("pre_login_marker", session)
            self.assertNotEqual(session["csrf_token"], previous_csrf)
            self.assertTrue(session["_permanent"])
            self.assertIn("auth_version", session)
        with self.assertLogs(application.app.logger, level="WARNING") as logs:
            response = self.client.get("/admin")
        self.assertEqual(response.status_code, 403)
        self.assertIn("authorization_denied", "\n".join(logs.output))
        self.assertNotIn("student", "\n".join(logs.output))

    def test_login_throttle_is_shared_and_does_not_store_identifiers(self):
        self.register()
        second_client = application.app.test_client()
        with self.assertLogs(application.app.logger, level="INFO") as captured:
            self.login(password="SensitiveLoginPassword123")
            for _ in range(9):
                self.login(password="IncorrectPassword123")
        log_output = "\n".join(captured.output)
        self.assertNotIn("SensitiveLoginPassword123", log_output)
        self.assertNotIn("student", log_output)

        with application.database() as connection:
            keys = connection.execute(
                "SELECT scope_hash FROM login_attempts"
            ).fetchall()
        self.assertEqual(len(keys), 2)
        self.assertTrue(
            all(
                "student" not in row["scope_hash"]
                and "127.0.0.1" not in row["scope_hash"]
                for row in keys
            )
        )

        second_client.get("/login")
        with second_client.session_transaction() as session:
            csrf_token = session["csrf_token"]
        response = second_client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "username": "student",
                "password": "StrongPass123",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Too many login attempts", response.data)

    def test_public_pages_do_not_expose_another_users_private_values(self):
        self.register("owner", email="owner@example.edu")
        self.login("owner")
        self.add_item("PRIVATE001")
        with application.database() as connection:
            owner = connection.execute(
                "SELECT password,email,contact FROM users WHERE username='owner'"
            ).fetchone()
            password_hash = owner["password"]
            private_email = owner["email"].encode("utf-8")
            private_contact = owner["contact"].encode("utf-8")
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("visitor", email="visitor@example.edu")
        self.login("visitor")
        dashboard = self.client.get("/")
        detail = self.client.get("/item/PRIVATE001")
        for response in (dashboard, detail):
            self.assertNotIn(password_hash.encode("utf-8"), response.data)
            self.assertNotIn(private_email, response.data)
            self.assertNotIn(private_contact, response.data)

    def test_security_headers_and_session_cookie_flags(self):
        self.assertTrue(application.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(application.app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

        environment = os.environ.copy()
        environment["SECRET_KEY"] = "test-only-secret-key-never-use-outside-this-suite-2026"
        environment["FLASK_DEBUG"] = "false"
        environment.pop("SESSION_COOKIE_SECURE", None)
        environment["CAMPUS_DB_PATH"] = str(
            Path(self.tempdir.name) / "secure-cookie-default.db"
        )
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import app; print(app.app.config['SESSION_COOKIE_SECURE'])",
            ],
            cwd=Path(application.__file__).parent,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.strip().endswith("True"))
        environment["SESSION_COOKIE_SECURE"] = "false"
        rejected = subprocess.run(
            [sys.executable, "-c", "import app"],
            cwd=Path(application.__file__).parent,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("SESSION_COOKIE_SECURE must be true", rejected.stderr)

    def test_authenticated_cookie_has_secure_http_only_and_samesite_flags(self):
        self.register("securecookie")
        with patch.dict(application.app.config, {"SESSION_COOKIE_SECURE": True}):
            secure_client = application.app.test_client()
            secure_client.get("/login", base_url="https://localhost")
            with secure_client.session_transaction(
                base_url="https://localhost"
            ) as session:
                csrf_token = session["csrf_token"]
            response = secure_client.post(
                "/login",
                base_url="https://localhost",
                data={
                    "csrf_token": csrf_token,
                    "username": "securecookie",
                    "password": "StrongPass123",
                },
            )
        self.assertEqual(response.status_code, 302)
        cookie = response.headers["Set-Cookie"]
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_password_change_revokes_other_sessions(self):
        self.register()
        self.login()
        other_client = application.app.test_client()
        other_client.get("/login")
        with other_client.session_transaction() as session:
            other_csrf = session["csrf_token"]
        second_login = other_client.post(
            "/login",
            data={
                "csrf_token": other_csrf,
                "username": "student",
                "password": "StrongPass123",
            },
        )
        self.assertEqual(second_login.status_code, 302)

        changed = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "change_password",
                "current_password": "StrongPass123",
                "new_password": "ChangedPassword123",
                "confirm_password": "ChangedPassword123",
            },
        )
        self.assertEqual(changed.status_code, 302)
        private_page = other_client.get("/notifications")
        self.assertEqual(private_page.status_code, 302)
        self.assertTrue(private_page.location.endswith("/login"))

    def test_admin_password_environment_overrides_existing_account(self):
        configured_password = "ConfiguredAdminPass123"
        with patch.dict(
            os.environ,
            {
                "ADMIN_USERNAME": "admin",
                "ADMIN_PASSWORD": configured_password,
            },
        ):
            application.init()

        with application.database() as connection:
            row = connection.execute(
                "SELECT password,role FROM users WHERE username='admin'"
            ).fetchone()
        self.assertEqual(row["role"], "admin")
        self.assertTrue(check_password_hash(row["password"], configured_password))
        response = self.login("admin", configured_password)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/admin"))

    def test_missing_secret_key_fails_outside_local_development(self):
        environment = os.environ.copy()
        environment.pop("SECRET_KEY", None)
        environment["FLASK_DEBUG"] = "false"
        result = subprocess.run(
            [sys.executable, "-c", "import app"],
            cwd=Path(application.__file__).parent,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SECRET_KEY", result.stderr)

    def test_generated_admin_password_is_not_written_to_logs(self):
        with patch.dict(
            os.environ,
            {"ADMIN_USERNAME": "fresh-admin", "ADMIN_PASSWORD": ""},
        ):
            with self.assertLogs(application.app.logger, level="WARNING") as captured:
                application.init()

        self.assertNotIn(
            "Generated initial admin password:",
            "\n".join(captured.output),
        )
        with application.database() as connection:
            account = connection.execute(
                "SELECT role FROM users WHERE username='fresh-admin'"
            ).fetchone()
        self.assertEqual(account["role"], "admin")

    def test_published_item_reads_remain_current_when_hash_index_is_stale(self):
        self.register()
        self.login()
        self.add_item("ITEM001")
        application.items.delete("ITEM001")

        board = self.client.get("/")
        detail = self.client.get("/item/ITEM001")
        self.assertEqual(board.status_code, 200)
        self.assertIn(b"Blue laptop", board.data)
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Blue laptop", detail.data)

    def test_item_detail_suggests_only_matching_opposite_status_reports(self):
        self.register()
        self.login()
        self.add_item("ITEM001", status="Found")
        self.add_item("ITEM002", status="Lost")
        self.add_item("ITEM003", status="Found")

        detail = self.client.get("/item/ITEM001")

        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Possible lost matches", detail.data)
        self.assertIn(b"ITEM002", detail.data)
        self.assertIn(b"Dates are within a day", detail.data)
        self.assertNotIn(b'href="/item/ITEM003"', detail.data)

        dashboard = self.client.get("/")
        self.assertIn(b"Possible lost-and-found matches", dashboard.data)
        self.assertIn(b"Same category", dashboard.data)

    def test_dashboard_explains_when_there_are_no_possible_matches(self):
        self.register()
        self.login()

        dashboard = self.client.get("/")

        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Possible lost-and-found matches", dashboard.data)
        self.assertIn(b"Create a report to get started", dashboard.data)

    def test_matching_reads_reports_from_sqlite_when_local_index_is_stale(self):
        self.register()
        self.login()
        self.add_item("ITEM001", status="Lost")
        self.add_item("ITEM002", status="Found")
        application.items.__init__()

        application.match(application.item_by_id("ITEM002"))

        with application.database() as connection:
            notification_count = connection.execute(
                "SELECT COUNT(*) FROM notifications"
            ).fetchone()[0]
        self.assertEqual(notification_count, 2)

    def test_matching_database_error_does_not_block_admin_report_creation(self):
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id

        with patch.object(
            application,
            "all_items",
            side_effect=sqlite3.OperationalError("database is locked"),
        ):
            response = self.add_item("ITEMMATCHERROR")

        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            item = connection.execute(
                "SELECT moderation_status FROM items WHERE item_id='ITEMMATCHERROR'"
            ).fetchone()
        self.assertEqual(item["moderation_status"], "Approved")
        dashboard = self.client.get("/")
        self.assertIn(b"automatic matching could not run", dashboard.data)

    def test_strong_match_queues_one_email_for_lost_reporter_only(self):
        self.create_strong_match()

        application.match(application.item_by_id("FOUND001"))
        with application.database() as connection:
            match_count = connection.execute(
                "SELECT COUNT(*) FROM match_notifications"
            ).fetchone()[0]
            notification_count = connection.execute(
                "SELECT COUNT(*) FROM notifications"
            ).fetchone()[0]
            email_status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(match_count, 1)
        self.assertEqual(notification_count, 2)
        self.assertEqual(email_status, "pending")

        with patch.object(application, "send_match_notification_email") as send_email:
            self.assertEqual(application.process_pending_match_emails(), 1)
        send_email.assert_called_once_with("lostowner@gmail.com")
        with application.database() as connection:
            sent_at = connection.execute(
                "SELECT email_sent_at FROM match_notifications"
            ).fetchone()["email_sent_at"]
        self.assertIsNotNone(sent_at)

    def test_new_lost_report_matches_an_existing_found_report(self):
        self.register("foundowner", email="foundowner@gmail.com")
        self.login("foundowner")
        self.add_item("FOUND001", status="Found")
        with self.client.session_transaction() as session:
            session.clear()
        self.register("lostowner", email="lostowner@gmail.com")
        self.login("lostowner")
        self.add_item("LOST001", status="Lost")
        with application.database() as connection:
            connection.execute(
                "UPDATE users SET email_verified=1 WHERE username='lostowner'"
            )

        application.match(application.item_by_id("LOST001"))

        with application.database() as connection:
            match_record = connection.execute(
                """
                SELECT lost_item_id,found_item_id,recipient_user_id,email_status
                FROM match_notifications
                """
            ).fetchone()
            lost_owner_id = connection.execute(
                "SELECT id FROM users WHERE username='lostowner'"
            ).fetchone()["id"]
        self.assertEqual(match_record["lost_item_id"], "LOST001")
        self.assertEqual(match_record["found_item_id"], "FOUND001")
        self.assertEqual(match_record["recipient_user_id"], lost_owner_id)
        self.assertEqual(match_record["email_status"], "pending")

    def test_unverified_gmail_and_weak_description_do_not_send_match_emails(self):
        self.create_strong_match(verify_lost_email=False)
        with application.database() as connection:
            status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(status, "skipped_unverified")
        with patch.object(application, "send_match_notification_email") as send_email:
            self.assertEqual(application.process_pending_match_emails(), 0)
        send_email.assert_not_called()

    def test_invalid_gmail_address_never_receives_match_alert(self):
        self.create_strong_match()
        with application.database() as connection:
            connection.execute(
                """
                UPDATE users
                SET email='lost..owner@gmail.com',email_verified=1
                WHERE username='lostowner'
                """
            )
        with patch.object(
            application, "send_match_notification_email"
        ) as send_email:
            self.assertEqual(application.process_pending_match_emails(), 1)
        send_email.assert_not_called()
        with application.database() as connection:
            status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(status, "skipped_unverified")

    def test_queued_match_email_is_skipped_when_found_item_becomes_claimed(self):
        self.create_strong_match()
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id

        claimed = self.client.post(
            "/admin/item/FOUND001/claimed",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(claimed.status_code, 302)
        with patch.object(
            application, "send_match_notification_email"
        ) as send_email:
            self.assertEqual(application.process_pending_match_emails(), 1)
        send_email.assert_not_called()
        with application.database() as connection:
            status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(status, "skipped_ineligible")

    def test_weak_description_overlap_does_not_send_match_email(self):
        self.create_strong_match(
            descriptions={
                "LOST001": "Leather wallet with a photo card and a small key.",
                "FOUND001": "Blue umbrella recovered near the gym entrance.",
            }
        )
        with application.database() as connection:
            weak_status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(weak_status, "skipped_weak")
        with patch.object(
            application, "send_match_notification_email"
        ) as send_email:
            self.assertEqual(application.process_pending_match_emails(), 0)
        send_email.assert_not_called()

    def test_match_email_failure_is_recorded_and_worker_can_retry(self):
        self.create_strong_match()
        with patch.object(
            application,
            "send_match_notification_email",
            side_effect=OSError("SMTP unavailable"),
        ):
            self.assertEqual(application.process_pending_match_emails(), 1)
        with application.database() as connection:
            failed_attempt = connection.execute(
                """
                SELECT email_status,email_attempts,email_sent_at,email_error
                FROM match_notifications
                """
            ).fetchone()
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()["id"]
        self.assertEqual(failed_attempt["email_status"], "failed")
        self.assertEqual(failed_attempt["email_attempts"], 1)
        self.assertIsNone(failed_attempt["email_sent_at"])
        self.assertEqual(failed_attempt["email_error"], "OSError")

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        retry_response = self.client.post(
            "/admin/match-notification/1/retry",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(retry_response.status_code, 302)
        with patch.object(application, "send_match_notification_email") as send_email:
            self.assertEqual(application.process_pending_match_emails(), 1)
        send_email.assert_called_once_with("lostowner@gmail.com")
        with application.database() as connection:
            final_status = connection.execute(
                "SELECT email_status,email_attempts FROM match_notifications"
            ).fetchone()
        self.assertEqual(final_status["email_status"], "sent")
        self.assertEqual(final_status["email_attempts"], 2)

    def test_profile_can_verify_gmail_and_admin_can_review_match(self):
        self.create_strong_match(verify_lost_email=False)
        with application.database() as connection:
            account = connection.execute(
                "SELECT id FROM users WHERE username='lostowner'"
            ).fetchone()
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()["id"]

        with self.client.session_transaction() as session:
            session["uid"] = account["id"]
        mail_environment = {
            "PUBLIC_BASE_URL": "http://testserver",
            "SMTP_HOST": "smtp.example.edu",
            "SMTP_PORT": "587",
            "SMTP_USERNAME": "",
            "SMTP_PASSWORD": "",
            "SMTP_USE_TLS": "true",
            "SMTP_FROM_EMAIL": "lostfound@example.edu",
        }
        with patch.dict(os.environ, mail_environment), patch.object(
            application, "send_email_message"
        ) as send_email:
            response = self.client.post(
                "/profile",
                data={
                    "csrf_token": self.csrf(),
                    "action": "send_email_verification",
                    "current_password": "StrongPass123",
                },
            )
        self.assertEqual(response.status_code, 302)
        send_email.assert_called_once()
        verification_url = re.search(
            r"https?://\S+", send_email.call_args.args[2]
        ).group(0)
        token = urlparse(verification_url).path.rsplit("/", 1)[-1]
        with application.database() as connection:
            stored_hash = connection.execute(
                "SELECT token_hash FROM email_verification_tokens"
            ).fetchone()["token_hash"]
        self.assertEqual(stored_hash, application.reset_token_hash(token))

        verification_path = urlparse(verification_url).path
        confirmation = self.client.get(verification_path)
        self.assertEqual(confirmation.status_code, 200)
        self.assertIn(b"Opening the link alone does not change your account", confirmation.data)
        with application.database() as connection:
            user_row = connection.execute(
                "SELECT email_verified FROM users WHERE username='lostowner'"
            ).fetchone()
            email_status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(user_row["email_verified"], 0)
        self.assertEqual(email_status, "skipped_unverified")
        rejected_post = self.client.post(verification_path)
        self.assertEqual(rejected_post.status_code, 400)
        verified = self.client.post(
            verification_path,
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(verified.status_code, 302)
        with application.database() as connection:
            user_row = connection.execute(
                "SELECT email_verified FROM users WHERE username='lostowner'"
            ).fetchone()
            email_status = connection.execute(
                "SELECT email_status FROM match_notifications"
            ).fetchone()["email_status"]
        self.assertEqual(user_row["email_verified"], 1)
        self.assertEqual(email_status, "pending")

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        admin_page = self.client.get("/admin")
        self.assertEqual(admin_page.status_code, 200)
        self.assertIn(b"Possible-match review", admin_page.data)
        self.assertIn(b"Blue laptop", admin_page.data)

    def test_admin_can_dismiss_match_without_approving_a_claim(self):
        self.create_strong_match()
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()["id"]
            user_id = connection.execute(
                "SELECT id FROM users WHERE username='foundowner'"
            ).fetchone()["id"]

        with self.client.session_transaction() as session:
            session["uid"] = user_id
        forbidden = self.client.post(
            "/admin/match-notification/1/dismiss",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(forbidden.status_code, 403)

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        dismissed = self.client.post(
            "/admin/match-notification/1/dismiss",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(dismissed.status_code, 302)
        with application.database() as connection:
            record = connection.execute(
                """
                SELECT review_status,email_status FROM match_notifications
                """
            ).fetchone()
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM claims").fetchone()[0],
                0,
            )
        self.assertEqual(record["review_status"], "Dismissed")
        self.assertEqual(record["email_status"], "dismissed")
        self.assertEqual(
            application.possible_matches(
                application.item_by_id("LOST001")
            ),
            [],
        )

    def test_contact_validation_normalizes_supported_values_and_rejects_invalid_values(self):
        valid_contacts = {
            "09171234567": "+639171234567",
            "+639171234567": "+639171234567",
            "639171234567": "+639171234567",
            "  LEONARD.LAB@GMAIL.COM  ": "leonard.lab@gmail.com",
        }
        for value, normalized in valid_contacts.items():
            with self.subTest(contact=value):
                self.assertEqual(application.normalize_contact(value), normalized)

        invalid_contacts = (
            "0917123456",
            "091712345678",
            "09171234abc",
            "+12345678901",
            "student@yahoo.com",
            "@gmail.com",
            "student..name@gmail.com",
            "student name@gmail.com",
        )
        for value in invalid_contacts:
            with self.subTest(contact=value):
                self.assertIsNone(application.normalize_contact(value))

        rejected = self.register("badcontact", contact="student@yahoo.com")
        self.assertEqual(rejected.status_code, 200)
        with application.database() as connection:
            account = connection.execute(
                "SELECT id FROM users WHERE username='badcontact'"
            ).fetchone()
        self.assertIsNone(account)

        accepted = self.register(
            "gmailuser",
            contact="  LEONARD.LAB@GMAIL.COM ",
        )
        self.assertEqual(accepted.status_code, 302)
        with application.database() as connection:
            contact = connection.execute(
                "SELECT contact FROM users WHERE username='gmailuser'"
            ).fetchone()["contact"]
        self.assertEqual(contact, "leonard.lab@gmail.com")

    def test_registration_username_allows_letters_only_and_limits_length(self):
        registration_page = self.client.get("/register")
        self.assertIn(b'pattern="\\p{L}+"', registration_page.data)
        self.assertIn(b"Use 3\xe2\x80\x9350 letters only.", registration_page.data)

        for username in ("student1", "student!", "student_name", "student name"):
            response = self.register(username)
            self.assertEqual(response.status_code, 200)
            with application.database() as connection:
                account = connection.execute(
                    "SELECT id FROM users WHERE username=?",
                    (username,),
                ).fetchone()
            self.assertIsNone(account)

        self.assertEqual(self.register("Ab").status_code, 200)
        self.assertEqual(self.register("Abc").status_code, 302)
        self.assertEqual(self.register("A" * 50).status_code, 302)
        self.assertEqual(self.register("A" * 51).status_code, 200)

    def test_notifications_filter_read_and_clear_are_account_scoped(self):
        self.register()
        self.login()
        with application.database() as connection:
            student_id = connection.execute(
                "SELECT id FROM users WHERE username='student'"
            ).fetchone()["id"]
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            unread_id = connection.execute(
                """
                INSERT INTO notifications(user_id,message,created,seen)
                VALUES(?,?,?,0)
                """,
                (student_id, "Student unread update", "2026-11-29T00:01:00"),
            ).lastrowid
            read_id = connection.execute(
                """
                INSERT INTO notifications(user_id,message,created,seen)
                VALUES(?,?,?,1)
                """,
                (student_id, "Student read update", "2026-11-29T00:00:00"),
            ).lastrowid
            admin_notification_id = connection.execute(
                """
                INSERT INTO notifications(user_id,message,created,seen)
                VALUES(?,?,?,0)
                """,
                (admin_id, "Admin-only update", "2026-11-29T00:02:00"),
            ).lastrowid

        unread_page = self.client.get("/notifications?filter=unread")
        self.assertEqual(unread_page.status_code, 200)
        self.assertIn(b"Student unread update", unread_page.data)
        self.assertNotIn(b"Student read update", unread_page.data)
        self.assertNotIn(b"Admin-only update", unread_page.data)
        with application.database() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT seen FROM notifications WHERE id=?",
                    (unread_id,),
                ).fetchone()["seen"],
                0,
            )

        read_page = self.client.get("/notifications?filter=read")
        self.assertIn(b"Student read update", read_page.data)
        self.assertNotIn(b"Student unread update", read_page.data)
        self.assertEqual(
            self.client.get("/notifications?filter=invalid").status_code,
            400,
        )

        response = self.client.post(
            f"/notifications/{unread_id}/read",
            data={"csrf_token": self.csrf(), "filter": "unread"},
        )
        self.assertEqual(response.status_code, 302)
        read_page = self.client.get("/notifications?filter=read")
        self.assertIn(b"Student unread update", read_page.data)

        response = self.client.post(
            f"/notifications/{admin_notification_id}/clear",
            data={"csrf_token": self.csrf(), "filter": "all"},
        )
        self.assertEqual(response.status_code, 404)
        self.client.post(
            f"/notifications/{read_id}/clear",
            data={"csrf_token": self.csrf(), "filter": "read"},
        )
        self.client.post(
            "/notifications/clear",
            data={"csrf_token": self.csrf(), "filter": "all"},
        )
        with application.database() as connection:
            remaining = connection.execute(
                "SELECT id,message FROM notifications"
            ).fetchall()
        self.assertEqual(
            [(row["id"], row["message"]) for row in remaining],
            [(admin_notification_id, "Admin-only update")],
        )

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        admin_page = self.client.get("/notifications")
        self.assertIn(b"Admin-only update", admin_page.data)
        self.assertNotIn(b"Student unread update", admin_page.data)
        response = self.client.post(
            "/notifications/clear",
            data={"csrf_token": self.csrf(), "filter": "all"},
        )
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM notifications").fetchone()[0],
                0,
            )

    def test_student_dashboard_explains_when_no_claimable_items_exist(self):
        self.register()
        self.login()
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Campus item board", response.data)
        self.assertNotIn(b"Found items you can claim", response.data)
        self.assertIn(b"Claim a found item", response.data)

    def test_student_reports_are_hidden_until_admin_approval_or_rejection(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(item_id="PENDING1", approved=False)
        self.add_item(item_id="PENDING2", approved=False)
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")

        board = self.client.get("/")
        self.assertNotIn(b"Blue laptop", board.data)
        self.assertNotIn(b"PENDING1", self.client.get("/search?q=PENDING1").data)
        self.assertEqual(self.client.get("/item/PENDING1").status_code, 404)
        self.submit_claim("PENDING1", "I can identify the sticker.")
        with application.database() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM claims WHERE item_id='PENDING1'"
                ).fetchone()[0],
                0,
            )

        with application.database() as connection:
            claimer_id = connection.execute(
                "SELECT id FROM users WHERE username='claimer'"
            ).fetchone()["id"]
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "moderation-csrf-token"

        admin_dashboard = self.client.get("/admin")
        self.assertIn(b"Report review queue", admin_dashboard.data)
        self.assertIn(b"PENDING1", admin_dashboard.data)
        self.assertIn(b"PENDING2", admin_dashboard.data)
        self.assertIn(b"Approve and publish", admin_dashboard.data)

        approved = self.client.post(
            "/admin/report/PENDING1/approve",
            data={"csrf_token": "moderation-csrf-token"},
        )
        rejected = self.client.post(
            "/admin/report/PENDING2/reject",
            data={"csrf_token": "moderation-csrf-token"},
        )
        self.assertEqual(approved.status_code, 302)
        self.assertEqual(rejected.status_code, 302)
        self.assertEqual(
            application.items.search("PENDING1")["moderation_status"],
            "Approved",
        )
        self.assertEqual(
            application.items.search("PENDING2")["moderation_status"],
            "Rejected",
        )

        with self.client.session_transaction() as session:
            session["uid"] = claimer_id
        board = self.client.get("/")
        self.assertIn(b"PENDING1", board.data)
        self.assertNotIn(b"PENDING2", board.data)
        self.assertIn(b"View details and claim", board.data)
        self.assertNotIn(b"Request to claim", board.data)
        detail = self.client.get("/item/PENDING1")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Request to claim", detail.data)
        self.assertIn(b'name="proof_image"', detail.data)
        self.assertEqual(self.client.get("/item/PENDING2").status_code, 404)

    def test_existing_reports_require_review_after_schema_migration(self):
        legacy_db = Path(self.tempdir.name) / "legacy-items.db"
        connection = sqlite3.connect(legacy_db)
        try:
            connection.executescript(
                """
                CREATE TABLE users(
                    id INTEGER PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    role TEXT NOT NULL
                );
                INSERT INTO users(id,username,password,role)
                VALUES(1,'legacy-owner','hash','student');
                CREATE TABLE items(
                    item_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    status TEXT NOT NULL,
                    description TEXT NOT NULL,
                    location TEXT NOT NULL,
                    date_reported TEXT NOT NULL,
                    contact TEXT NOT NULL,
                    owner_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                INSERT INTO items
                (item_id,name,category,status,description,location,date_reported,
                 contact,owner_id,created_at)
                VALUES('OLD001','Old bag','Personal','Lost','Blue bag','Library',
                       '2026-11-28','owner@example.edu',1,'2026-11-28T10:00:00');
                """
            )
            connection.commit()
        finally:
            connection.close()

        original_db = application.DB
        application.DB = legacy_db
        try:
            application.init()
            application.load()
            self.assertEqual(
                application.items.search("OLD001")["moderation_status"],
                "Pending",
            )
            with application.database() as connection:
                migrated_user = connection.execute(
                    """
                    SELECT user_type,password,auth_version FROM users WHERE id=1
                    """
                ).fetchone()
                self.assertEqual(migrated_user["user_type"], "Student")
                self.assertEqual(migrated_user["password"], "hash")
                self.assertEqual(migrated_user["auth_version"], 1)
            with self.client.session_transaction() as session:
                session["uid"] = 1
            stale_session = self.client.get("/profile")
            self.assertEqual(stale_session.status_code, 302)
            self.assertTrue(stale_session.location.endswith("/login"))
        finally:
            application.DB = original_db
            application.load()

    def test_student_sees_why_another_students_lost_report_is_not_claimable(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(status="Lost")
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"If you have physically found this item", response.data)
        self.assertNotIn(b"Request to claim", response.data)

    def test_student_can_open_report_without_photo_and_mark_it_found(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(item_id="NOPHOTO", status="Lost")

        board = self.client.get("/")
        self.assertIn(b"/item/NOPHOTO", board.data)
        self.assertIn(b"No photo available", board.data)

        detail = self.client.get("/item/NOPHOTO")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"No photo was added to this report.", detail.data)
        self.assertIn(b'href="/item/NOPHOTO/found"', detail.data)
        self.assertNotIn(b"<img", detail.data)

        handoff_form = self.client.get("/item/NOPHOTO/found")
        self.assertEqual(handoff_form.status_code, 200)
        self.assertIn(b'name="finder_name"', handoff_form.data)
        self.assertIn(b'name="contact_number"', handoff_form.data)
        self.assertIn(b'name="pickup_location"', handoff_form.data)

        invalid_handoff = self.client.post(
            "/item/NOPHOTO/found",
            data={
                "csrf_token": self.csrf(),
                "finder_name": "Finder Student",
                "contact_number": "not a phone",
                "pickup_location": "Library front desk",
            },
        )
        self.assertEqual(invalid_handoff.status_code, 200)
        self.assertEqual(application.items.search("NOPHOTO")["status"], "Lost")

        response = self.client.post(
            "/item/NOPHOTO/found",
            data={
                "csrf_token": self.csrf(),
                "finder_name": "Finder Student",
                "contact_number": "09171234567",
                "pickup_location": "Library front desk",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(application.items.search("NOPHOTO")["status"], "Found")
        with application.database() as connection:
            handoff = connection.execute(
                """
                SELECT finder_name,contact_number,pickup_location
                FROM found_reports WHERE item_id='NOPHOTO'
                """
            ).fetchone()
            admin_notification = connection.execute(
                """
                SELECT message FROM notifications
                WHERE user_id=(SELECT id FROM users WHERE role='admin')
                  AND item_id='NOPHOTO'
                """
            ).fetchone()
        self.assertEqual(handoff["finder_name"], "Finder Student")
        self.assertEqual(handoff["contact_number"], "+639171234567")
        self.assertEqual(handoff["pickup_location"], "Library front desk")
        self.assertIn("New found-item handoff", admin_notification["message"])

        self.client.post("/logout", data={"csrf_token": self.csrf()})
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        admin_notifications = self.client.get("/notifications")
        self.assertIn(b"Review handoff details", admin_notifications.data)
        dashboard = self.client.get("/admin")
        self.assertIn(b"Found-item handoffs", dashboard.data)
        self.assertIn(b"Finder Student", dashboard.data)
        self.assertIn(b"+639171234567", dashboard.data)
        self.assertIn(b"Library front desk", dashboard.data)
        self.assertIn(b"Delete after pickup", dashboard.data)

        deletion = self.client.post(
            "/delete/NOPHOTO",
            data={
                "csrf_token": self.csrf(),
                "return_to": "found-handoffs",
            },
        )
        self.assertEqual(deletion.status_code, 302)
        self.assertTrue(deletion.location.endswith("#found-handoffs"))
        self.assertIsNone(application.items.search("NOPHOTO"))
        with application.database() as connection:
            remaining_handoff = connection.execute(
                "SELECT 1 FROM found_reports WHERE item_id='NOPHOTO'"
            ).fetchone()
        self.assertIsNone(remaining_handoff)

    def test_password_visibility_controls_and_auth_design_assets(self):
        response = self.client.get("/login")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("auth-layout", html)
        self.assertIn('data-password-toggle="password"', html)
        self.assertIn("password-toggle.js", html)
        self.assertIn("form-submit.js", html)

        css = self.client.get("/static/dashboard.css")
        notifications_css = self.client.get("/static/notifications.css")
        script = self.client.get("/static/password-toggle.js")
        submit_script = self.client.get("/static/form-submit.js")
        self.assertEqual(css.status_code, 200)
        css_content = css.data
        self.assertIn(b".auth-layout", css_content)
        self.assertEqual(notifications_css.status_code, 200)
        self.assertIn(b".notifications-page", notifications_css.data)
        self.assertEqual(script.status_code, 200)
        script_content = script.data
        self.assertIn(b'aria-pressed', script_content)
        self.assertEqual(submit_script.status_code, 200)
        self.assertIn(b"aria-busy", submit_script.data)
        css.close()
        notifications_css.close()
        script.close()
        submit_script.close()

        self.register()
        self.login()
        profile = self.client.get("/profile")
        self.assertEqual(profile.status_code, 200)
        self.assertEqual(profile.get_data(as_text=True).count("data-password-toggle="), 6)

    def test_registration_accepts_eight_characters_and_rejects_seven(self):
        response = self.register("eightchar", "Strong1A")
        self.assertEqual(response.status_code, 302)

        response = self.register("sevenchr", "Short1A")
        self.assertEqual(response.status_code, 200)
        with application.database() as connection:
            account = connection.execute(
                "SELECT id FROM users WHERE username='sevenchr'"
            ).fetchone()
        self.assertIsNone(account)

    def test_registration_requires_and_saves_campus_category(self):
        registration_page = self.client.get("/register")
        self.assertIn(b'name="user_type" required', registration_page.data)
        for user_type in ("Student", "Faculty", "Staff"):
            username = f"{user_type.lower()}acct"
            response = self.register(
                username,
                "StrongPass123",
                user_type=user_type,
            )
            self.assertEqual(response.status_code, 302)
            with application.database() as connection:
                account = connection.execute(
                    "SELECT role,user_type FROM users WHERE username=?",
                    (username,),
                ).fetchone()
            self.assertEqual(
                (account["role"], account["user_type"]),
                ("student", user_type),
            )

        invalid = self.register(
            "unknownrole",
            "StrongPass123",
            user_type="Visitor",
        )
        self.assertEqual(invalid.status_code, 200)
        self.assertIn(b"Choose whether you are a student", invalid.data)
        with application.database() as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT id FROM users WHERE username='unknownrole'"
                ).fetchone()
            )

        self.login("facultyacct")
        profile = self.client.get("/profile")
        self.assertIn(b"Faculty", profile.data)
        dashboard = self.client.get("/")
        self.assertIn(b"Faculty workspace", dashboard.data)

    def test_student_and_admin_profiles_can_change_password(self):
        self.register()
        self.login()
        profile = self.client.get("/profile")
        self.assertEqual(profile.status_code, 200)
        self.assertIn(b"Student", profile.data)

        invalid = {
            "csrf_token": self.csrf(),
            "current_password": "wrong-current",
            "new_password": "NewStrongPass456",
            "confirm_password": "NewStrongPass456",
        }
        response = self.client.post("/profile", data=invalid)
        self.assertEqual(response.status_code, 200)

        mismatch = dict(invalid)
        mismatch["current_password"] = "StrongPass123"
        mismatch["new_password"] = "Short1A"
        mismatch["confirm_password"] = "Short1A"
        response = self.client.post("/profile", data=mismatch)
        self.assertEqual(response.status_code, 200)

        mismatch["new_password"] = "NewPass1"
        mismatch["confirm_password"] = "OtherPass1"
        response = self.client.post("/profile", data=mismatch)
        self.assertEqual(response.status_code, 200)

        update = dict(mismatch)
        update["confirm_password"] = "NewPass1"
        response = self.client.post("/profile", data=update)
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            student_hash = connection.execute(
                "SELECT password FROM users WHERE username='student'"
            ).fetchone()["password"]
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        self.assertTrue(check_password_hash(student_hash, "NewPass1"))

        self.assume_user(admin_id)
        admin_profile = self.client.get("/profile")
        self.assertEqual(admin_profile.status_code, 200)
        self.assertIn(b"Administrator", admin_profile.data)

    def test_profile_can_change_username_and_keep_admin_on_restart(self):
        self.register()
        with application.database() as connection:
            admin = connection.execute(
                "SELECT id,username FROM users WHERE role='admin' ORDER BY id LIMIT 1"
            ).fetchone()
            connection.execute(
                "UPDATE users SET password=? WHERE id=?",
                (
                    application.generate_password_hash("CurrentAdminPass123"),
                    admin["id"],
                ),
            )
        self.login(admin["username"], "CurrentAdminPass123")

        duplicate = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "update_username",
                "username": "student",
                "current_password": "CurrentAdminPass123",
            },
        )
        self.assertEqual(duplicate.status_code, 200)
        self.assertIn(b"That username is already registered.", duplicate.data)

        invalid_password = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "update_username",
                "username": "CampusAdmin",
                "current_password": "incorrect",
            },
        )
        self.assertEqual(invalid_password.status_code, 200)
        self.assertIn(b"Current password is incorrect.", invalid_password.data)

        updated = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "update_username",
                "username": "CampusAdmin",
                "current_password": "CurrentAdminPass123",
            },
        )
        self.assertEqual(updated.status_code, 302)

        with patch.dict(
            os.environ,
            {"ADMIN_USERNAME": "", "ADMIN_PASSWORD": ""},
        ):
            application.init()

        with application.database() as connection:
            admins = connection.execute(
                "SELECT username FROM users WHERE role='admin'"
            ).fetchall()
        self.assertEqual([row["username"] for row in admins], ["CampusAdmin"])

    def test_profile_can_update_recovery_email(self):
        self.register()
        self.login()
        response = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "update_email",
                "email": "new-address@example.edu",
                "current_password": "StrongPass123",
            },
        )
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            email = connection.execute(
                "SELECT email FROM users WHERE username='student'"
            ).fetchone()["email"]
        self.assertEqual(email, "new-address@example.edu")

    def test_profile_contact_update_validates_and_normalizes_contact(self):
        self.register()
        self.login()
        profile = self.client.get("/profile")
        self.assertIn(b"data-contact-validation", profile.data)

        invalid = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "update_contact",
                "contact": "student@outlook.com",
                "current_password": "StrongPass123",
            },
        )
        self.assertEqual(invalid.status_code, 200)
        with application.database() as connection:
            contact = connection.execute(
                "SELECT contact FROM users WHERE username='student'"
            ).fetchone()["contact"]
        self.assertEqual(contact, "+639171234567")

        valid = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf(),
                "action": "update_contact",
                "contact": "  Student.Name@Gmail.com ",
                "current_password": "StrongPass123",
            },
        )
        self.assertEqual(valid.status_code, 302)
        with application.database() as connection:
            contact = connection.execute(
                "SELECT contact FROM users WHERE username='student'"
            ).fetchone()["contact"]
        self.assertEqual(contact, "student.name@gmail.com")

    def test_email_password_recovery_link_is_one_use(self):
        self.register()
        mail_environment = {
            "PUBLIC_BASE_URL": "http://testserver",
            "SMTP_HOST": "smtp.example.edu",
            "SMTP_PORT": "587",
            "SMTP_USERNAME": "",
            "SMTP_PASSWORD": "",
            "SMTP_USE_TLS": "true",
            "SMTP_FROM_EMAIL": "lostfound@example.edu",
        }
        with patch.dict(os.environ, mail_environment), patch.object(
            application, "send_password_reset_email"
        ) as send_email:
            response = self.client.post(
                "/forgot-password",
                data={
                    "csrf_token": self.csrf(),
                    "email": "student@example.edu",
                },
            )
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"If an account uses that email", response.data)
            send_email.assert_called_once()

            reset_path = urlparse(send_email.call_args.args[1]).path
            token = reset_path.rsplit("/", 1)[-1]
            with application.database() as connection:
                token_hash = connection.execute(
                    "SELECT token_hash FROM password_reset_tokens"
                ).fetchone()["token_hash"]
            self.assertEqual(token_hash, application.reset_token_hash(token))
            self.assertNotEqual(token_hash, token)

            response = self.client.get(reset_path)
            self.assertEqual(response.status_code, 200)
            response = self.client.post(
                reset_path,
                data={
                    "csrf_token": self.csrf(),
                    "password": "RecoveredPass456",
                    "confirm_password": "RecoveredPass456",
                },
            )
            self.assertEqual(response.status_code, 302)

        with application.database() as connection:
            account = connection.execute(
                "SELECT password FROM users WHERE username='student'"
            ).fetchone()
            token_count = connection.execute(
                "SELECT COUNT(*) FROM password_reset_tokens"
            ).fetchone()[0]
        self.assertTrue(check_password_hash(account["password"], "RecoveredPass456"))
        self.assertEqual(token_count, 0)
        self.assertEqual(self.client.get(reset_path).status_code, 400)

    def test_forgot_password_preserves_invalid_email_and_shows_field_error(self):
        recovery_settings = {"public_base": "http://testserver"}
        with patch.object(
            application,
            "password_email_settings",
            return_value=recovery_settings,
        ):
            response = self.client.post(
                "/forgot-password",
                data={
                    "csrf_token": self.csrf(),
                    "email": "not-an-email",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'value="not-an-email"', response.data)
        self.assertIn(b"Enter a valid email address.", response.data)
        self.assertIn(b'aria-invalid="true"', response.data)

    def test_password_recovery_email_errors_do_not_log_recipient(self):
        self.register()
        recipient = "student@example.edu"
        recovery_settings = {"public_base": "http://testserver"}
        with patch.object(
            application,
            "password_email_settings",
            return_value=recovery_settings,
        ), patch.object(
            application,
            "send_password_reset_email",
            side_effect=RuntimeError(f"Delivery failed for {recipient}"),
        ), self.assertLogs(application.app.logger, level="ERROR") as captured:
            response = self.client.post(
                "/forgot-password",
                data={"csrf_token": self.csrf(), "email": recipient},
            )

        self.assertEqual(response.status_code, 200)
        self.assertNotIn(recipient, "\n".join(captured.output))

    def test_admin_can_issue_student_temporary_password_and_force_change(self):
        self.register()
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            student_id = connection.execute(
                "SELECT id FROM users WHERE username='student'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "admin-reset-token"

        dashboard = self.client.get("/admin")
        self.assertIn(b"student@example.edu", dashboard.data)
        self.assertIn(b"Issue temporary password", dashboard.data)
        response = self.client.post(
            f"/admin/user/{student_id}/reset-password",
            data={"csrf_token": "admin-reset-token"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        temporary_password_match = re.search(
            rb"Temporary password:</strong> <code>([A-Za-z0-9_-]+)</code>",
            response.data,
        )
        self.assertIsNotNone(temporary_password_match)
        temporary_password = temporary_password_match.group(1).decode("ascii")
        self.assertNotIn(
            temporary_password,
            response.headers.get("Set-Cookie", ""),
        )
        dashboard = self.client.get("/admin")
        self.assertNotIn(temporary_password.encode("ascii"), dashboard.data)
        with application.database() as connection:
            required = connection.execute(
                "SELECT password_reset_required FROM users WHERE id=?",
                (student_id,),
            ).fetchone()["password_reset_required"]
        self.assertEqual(required, 1)
        student_client = application.app.test_client()
        student_client.get("/login")
        with student_client.session_transaction() as session:
            csrf_token = session["csrf_token"]
        response = student_client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "username": "student",
                "password": temporary_password,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/profile"))
        with student_client.session_transaction() as session:
            csrf_token = session["csrf_token"]
        response = student_client.get("/")
        self.assertTrue(response.location.endswith("/profile"))
        response = student_client.post(
            "/profile",
            data={
                "csrf_token": csrf_token,
                "action": "change_password",
                "current_password": temporary_password,
                "new_password": "ChangedStudent1",
                "confirm_password": "ChangedStudent1",
            },
        )
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            required = connection.execute(
                "SELECT password_reset_required FROM users WHERE id=?",
                (student_id,),
            ).fetchone()["password_reset_required"]
        self.assertEqual(required, 0)

    def test_admin_can_remove_account_and_cascaded_data(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        item_photo = BytesIO()
        Image.new("RGB", (20, 12), color="navy").save(item_photo, format="PNG")
        item_photo.seek(0)
        self.add_item(status="Found", photo=(item_photo, "item.png"))
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        self.submit_claim("ITEM001", "I can identify the sticker.")
        with application.database() as connection:
            owner_id = connection.execute(
                "SELECT id FROM users WHERE username='owner'"
            ).fetchone()["id"]
            claim = connection.execute(
                "SELECT proof_image_path FROM claims WHERE item_id='ITEM001'"
            ).fetchone()
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            item = connection.execute(
                "SELECT image_path FROM items WHERE item_id='ITEM001'"
            ).fetchone()
        item_file = application.UPLOAD_FOLDER / Path(item["image_path"]).name
        proof_file = application.CLAIM_PROOF_FOLDER / claim["proof_image_path"]
        self.assertTrue(item_file.is_file())
        self.assertTrue(proof_file.is_file())

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "delete-account-token"
        dashboard = self.client.get("/admin")
        self.assertIn(b"Remove account", dashboard.data)
        response = self.client.post(
            f"/admin/user/{owner_id}/delete",
            data={"csrf_token": "delete-account-token"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("#accounts"))

        with application.database() as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT id FROM users WHERE id=?",
                    (owner_id,),
                ).fetchone()
            )
            self.assertIsNone(
                connection.execute(
                    "SELECT item_id FROM items WHERE item_id='ITEM001'"
                ).fetchone()
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM claims WHERE item_id='ITEM001'"
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM notifications WHERE user_id=?",
                    (owner_id,),
                ).fetchone()[0],
                0,
            )
            self.assertIsNotNone(
                connection.execute(
                    "SELECT id FROM users WHERE username='claimer'"
                ).fetchone()
            )
        self.assertIsNone(application.items.search("ITEM001"))
        self.assertFalse(item_file.exists())
        self.assertFalse(proof_file.exists())

    def test_admin_cannot_remove_self_and_can_remove_other_admin(self):
        self.register()
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            other_admin_id = connection.execute(
                """
                INSERT INTO users(username,password,role)
                VALUES(?,?, 'admin')
                """,
                ("other-admin", application.generate_password_hash("OtherPass123")),
            ).lastrowid
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "admin-delete-token"

        self_response = self.client.post(
            f"/admin/user/{admin_id}/delete",
            data={"csrf_token": "admin-delete-token"},
            follow_redirects=True,
        )
        self.assertIn(
            b"You cannot remove your own administrator account.",
            self_response.data,
        )
        with application.database() as connection:
            self.assertIsNotNone(
                connection.execute(
                    "SELECT id FROM users WHERE id=?",
                    (admin_id,),
                ).fetchone()
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role='admin'"
                ).fetchone()[0],
                2,
            )

        other_response = self.client.post(
            f"/admin/user/{other_admin_id}/delete",
            data={"csrf_token": "admin-delete-token"},
        )
        self.assertEqual(other_response.status_code, 302)
        with application.database() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role='admin'"
                ).fetchone()[0],
                1,
            )

    def test_non_admin_cannot_remove_accounts(self):
        self.register("student", "StudentPass123")
        self.login("student", "StudentPass123")
        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        response = self.client.post(
            f"/admin/user/{admin_id}/delete",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(response.status_code, 403)

    def test_post_requires_csrf_token(self):
        response = self.client.post("/register", data={"username": "student", "password": "StrongPass123"})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Check the information you submitted", response.data)

    def test_http_errors_render_safe_pages_and_unsupported_methods_stay_405(self):
        response = self.client.get("/not-a-real-page")
        self.assertEqual(response.status_code, 404)
        self.assertIn(b"The page or item you requested could not be found", response.data)
        self.assertIn(b'href="/"', response.data)

        response = self.client.put("/login")
        self.assertEqual(response.status_code, 405)
        self.assertIn(b"does not support that type of request", response.data)

    def test_missing_admin_item_and_conflict_responses_use_correct_status_pages(self):
        self.register()
        self.login()
        self.add_item("ITEM001")
        with self.client.session_transaction() as session:
            student_id = session["uid"]

        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            cursor = connection.execute(
                """
                INSERT INTO claims(item_id,user_id,message,status)
                VALUES(?,?,?,'Rejected')
                """,
                ("ITEM001", student_id, "Proof request"),
            )
            claim_id = cursor.lastrowid

        with self.client.session_transaction() as session:
            session["uid"] = admin_id

        missing = self.client.get("/edit/DOESNOTEXIST")
        self.assertEqual(missing.status_code, 404)

        conflict = self.client.post(
            f"/admin/claim/{claim_id}/clear-orphaned",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(conflict.status_code, 409)
        self.assertIn(b"Request conflict", conflict.data)

        self.register()
        self.login()
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 403)
        self.assertIn(b"You do not have permission", response.data)

    def test_oversized_request_uses_friendly_413_page(self):
        response = self.client.post(
            "/register",
            data={
                "csrf_token": "oversized-request",
                "unused": "x" * (application.MAX_UPLOAD_BYTES + 1024),
            },
        )
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"request exceeds the 5 MB upload limit", response.data)

    def test_database_failure_returns_safe_500_and_logs_exception(self):
        sensitive_detail = "database path must not appear in response"
        with application.database() as connection:
            user_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = user_id
        with patch.object(
            application,
            "conn",
            side_effect=sqlite3.OperationalError(sensitive_detail),
        ), patch.dict(application.app.config, {"PROPAGATE_EXCEPTIONS": False}):
            with self.assertLogs(application.app.logger, level="ERROR") as logs:
                response = self.client.get("/")

        self.assertEqual(response.status_code, 500)
        self.assertIn(b"We could not complete your request", response.data)
        self.assertNotIn(sensitive_detail.encode(), response.data)
        self.assertNotIn(str(application.DB).encode(), response.data)
        self.assertIn("OperationalError", "\n".join(logs.output))

    def test_item_crud_and_invalid_status_validation(self):
        self.register()
        self.login()
        response = self.add_item()
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(application.items.search("ITEM001"))

        self.assertEqual(self.client.get("/edit/ITEM001").status_code, 403)
        response = self.client.post(
            "/edit/ITEM001",
            data={
                "csrf_token": self.csrf(),
                "name": "Blue laptop",
                "category": "Electronics",
                "status": "Unknown",
                "description": "Blue laptop",
                "location": "Library",
                "date_reported": "2026-11-28",
                "contact": "09171234567",
            },
        )
        self.assertEqual(response.status_code, 403)
        response = self.client.post(
            "/delete/ITEM001",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(application.items.search("ITEM001")["status"], "Found")

        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "admin-edit-token"
        response = self.client.post(
            "/edit/ITEM001",
            data={
                "csrf_token": "admin-edit-token",
                "name": "Blue laptop",
                "category": "Electronics",
                "status": "Unknown",
                "description": "Blue laptop",
                "location": "Library",
                "date_reported": "2026-11-28",
                "contact": "09171234567",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(application.items.search("ITEM001")["status"], "Found")
        response = self.client.post(
            "/delete/ITEM001",
            data={"csrf_token": "admin-edit-token"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(application.items.search("ITEM001"))

    def test_item_text_fields_accept_punctuation_and_reject_invalid_ids(self):
        self.register()
        self.login()
        add_page = self.client.get("/add")
        self.assertIn(b"data-item-text", add_page.data)
        self.assertIn(b"data-alphanumeric-id", add_page.data)

        valid_data = {
            "csrf_token": self.csrf(),
            "item_id_mode": "manual",
            "item_id": "GOODITEM2",
            "name": "Blue bottle 2",
            "category": "Electronics",
            "status": "Found",
            "description": "Black case version 2",
            "location": "Building 4 room 12",
            "date_reported": "2026-11-28",
            "contact": "09171234567",
        }
        added = self.client.post("/add", data=valid_data)
        self.assertEqual(added.status_code, 302)
        self.assertIsNotNone(application.items.search("GOODITEM2"))

        punctuation_values = (
            ("name", "Blue bottle!"),
            ("location", "Building #4"),
            ("description", "Black case! Owner's label: 2nd floor."),
        )
        for index, (field, value) in enumerate(punctuation_values, start=1):
            data = dict(valid_data)
            data["item_id"] = f"PUNCTUATED{index}"
            data[field] = value
            response = self.client.post("/add", data=data)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(application.items.search(data["item_id"])[field], value)

        invalid_item_id = dict(valid_data)
        invalid_item_id["item_id"] = "BAD-ID2"
        response = self.client.post("/add", data=invalid_item_id)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(application.items.search("BAD-ID2"))

        invalid_control_data = dict(valid_data)
        invalid_control_data.update(item_id="BADCONTROL", description="Black\x01case")
        response = self.client.post("/add", data=invalid_control_data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(application.items.search("BADCONTROL"))

        invalid_contact_data = dict(valid_data)
        invalid_contact_data.update(item_id="BADCONTACT", contact="09171234abc")
        response = self.client.post("/add", data=invalid_contact_data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(application.items.search("BADCONTACT"))

        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id

        edit_page = self.client.get("/edit/GOODITEM2")
        self.assertIn(b"data-item-text", edit_page.data)
        valid_edit_data = {
            "csrf_token": self.csrf(),
            "name": valid_data["name"],
            "category": valid_data["category"],
            "status": valid_data["status"],
            "description": valid_data["description"],
            "location": valid_data["location"],
            "date_reported": valid_data["date_reported"],
            "contact": valid_data["contact"],
        }
        for field, value in punctuation_values:
            data = dict(valid_edit_data)
            data[field] = value
            response = self.client.post("/edit/GOODITEM2", data=data)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(
                application.items.search("GOODITEM2")[field],
                value,
            )

        invalid_contact_edit = dict(valid_edit_data)
        invalid_contact_edit["contact"] = "student@outlook.com"
        response = self.client.post("/edit/GOODITEM2", data=invalid_contact_edit)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            application.items.search("GOODITEM2")["contact"],
            "+639171234567",
        )

        valid_contact_edit = dict(valid_edit_data)
        valid_contact_edit["contact"] = "  Student.Name@Gmail.com "
        response = self.client.post("/edit/GOODITEM2", data=valid_contact_edit)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            application.items.search("GOODITEM2")["contact"],
            "student.name@gmail.com",
        )

    def test_item_category_choices_and_other_custom_value(self):
        self.register()
        self.login()
        add_page = self.client.get("/add")
        self.assertIn(b'<select id="category" name="category" required>', add_page.data)
        self.assertIn(b">Electronics</option>", add_page.data)
        self.assertIn(b">Other</option>", add_page.data)
        self.assertIn(b'name="item_id_mode"', add_page.data)
        self.assertIn(b'name="item_id"', add_page.data)
        self.assertIn(b"/static/report-form.js", add_page.data)
        self.assertIn("script-src 'self'", add_page.headers["Content-Security-Policy"])
        report_form_script = self.client.get("/static/report-form.js")
        self.assertEqual(report_form_script.status_code, 200)
        self.assertIn(b"itemIdInput.required = !automatic", report_form_script.data)
        report_form_script.close()

        data = {
            "csrf_token": self.csrf(),
            "item_id_mode": "automatic",
            "name": "Student instrument",
            "category": "Other",
            "category_other": "",
            "status": "Found",
            "description": "Small musical instrument",
            "location": "Music building",
            "date_reported": "2026-11-28",
            "contact": "09171234567",
        }
        missing_custom_category = self.client.post("/add", data=data)
        self.assertEqual(missing_custom_category.status_code, 200)
        self.assertIn(b"Specify the item category", missing_custom_category.data)
        self.assertIsNone(application.items.search("CUSTOM01"))

        data["category_other"] = "Musical instruments"
        added = self.client.post("/add", data=data)
        self.assertEqual(added.status_code, 302)
        generated_id = self.latest_item_id()
        self.assertEqual(
            application.items.search(generated_id)["category"],
            "Musical instruments",
        )

        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        edit_page = self.client.get(f"/edit/{generated_id}")
        self.assertIn(b'value="Musical instruments"', edit_page.data)

        data.update(
            {
                "csrf_token": self.csrf(),
                "category": "Electronics",
                "category_other": "",
            }
        )
        updated = self.client.post(f"/edit/{generated_id}", data=data)
        self.assertEqual(updated.status_code, 302)
        self.assertEqual(
            application.items.search(generated_id)["category"],
            "Electronics",
        )

    def test_item_id_is_generated_and_unique(self):
        self.register()
        self.login()

        first = self.client.post(
            "/add",
            data={
                "csrf_token": self.csrf(),
                "item_id_mode": "automatic",
                "name": "First test item",
                "category": "Electronics",
                "status": "Found",
                "description": "First item for generated ID test",
                "location": "Library",
                "date_reported": "2026-11-28",
                "contact": "09171234567",
            },
            follow_redirects=True,
        )
        self.assertEqual(first.status_code, 200)
        first_id = self.latest_item_id()

        second = self.client.post(
            "/add",
            data={
                "csrf_token": self.csrf(),
                "item_id_mode": "automatic",
                "name": "Second test item",
                "category": "Electronics",
                "status": "Found",
                "description": "Second item for generated ID test",
                "location": "Library",
                "date_reported": "2026-11-28",
                "contact": "09171234567",
            },
            follow_redirects=True,
        )
        self.assertEqual(second.status_code, 200)
        second_id = self.latest_item_id()
        self.assertRegex(first_id, r"^ITEM[A-F0-9]{12}$")
        self.assertRegex(second_id, r"^ITEM[A-F0-9]{12}$")
        self.assertNotEqual(first_id, second_id)
        self.assertIn(first_id.encode(), first.data)
        self.assertIn(second_id.encode(), second.data)
        with application.database() as connection:
            generated_count = connection.execute(
                "SELECT COUNT(DISTINCT item_id) FROM items"
            ).fetchone()[0]
        self.assertEqual(generated_count, 2)

        missing_manual_id = self.client.post(
            "/add",
            data={
                "csrf_token": self.csrf(),
                "item_id_mode": "manual",
                "name": "Manual ID test item",
                "category": "Electronics",
                "status": "Found",
                "description": "Manual ID required test",
                "location": "Library",
                "date_reported": "2026-11-28",
                "contact": "09171234567",
            },
        )
        self.assertEqual(missing_manual_id.status_code, 200)
        self.assertIn(b"Item ID is required", missing_manual_id.data)

        manual_report = self.add_item(item_id="PERSONALID42")
        self.assertEqual(manual_report.status_code, 302)
        self.assertIsNotNone(application.items.search("PERSONALID42"))
        duplicate = self.add_item(item_id="PERSONALID42")
        self.assertEqual(duplicate.status_code, 200)
        self.assertIn(b"Item ID already exists.", duplicate.data)

    def test_students_can_mark_lost_reports_found_and_notify_reporter(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(item_id="ITEM001", status="Lost")
        self.add_item(item_id="ITEM002", status="Lost")
        with application.database() as connection:
            owner_id = connection.execute(
                "SELECT id FROM users WHERE username='owner'"
            ).fetchone()["id"]
        dashboard = self.client.get("/")
        self.assertIn(b"I found this item", dashboard.data)
        self.assertNotIn(b'href="/edit/ITEM001"', dashboard.data)
        self.assertNotIn(b'action="/delete/ITEM001"', dashboard.data)

        self.client.post("/logout", data={"csrf_token": self.csrf()})
        self.register("finder", "FinderPass123")
        self.login("finder", "FinderPass123")
        dashboard = self.client.get("/")
        self.assertIn(b"I found this item", dashboard.data)
        response = self.client.post(
            "/item/ITEM001/found",
            data={
                "csrf_token": self.csrf(),
                "finder_name": "Finder Student",
                "contact_number": "09171234567",
                "pickup_location": "Student Center",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(application.items.search("ITEM001")["status"], "Found")
        with application.database() as connection:
            notification = connection.execute(
                """
                SELECT message FROM notifications
                WHERE user_id=? AND item_id=?
                  AND message LIKE '%marked item ITEM001 as found%'
                """,
                (owner_id, "ITEM001"),
            ).fetchone()
        self.assertEqual(
            notification["message"],
            "Another student marked item ITEM001 as found.",
        )

        self.client.post("/logout", data={"csrf_token": self.csrf()})
        self.login("owner", "OwnerPass123")
        response = self.client.post(
            "/item/ITEM002/found",
            data={
                "csrf_token": self.csrf(),
                "finder_name": "Owner Student",
                "contact_number": "09171234567",
                "pickup_location": "Registrar office",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(application.items.search("ITEM002")["status"], "Found")
        with application.database() as connection:
            status = connection.execute(
                "SELECT status FROM items WHERE item_id='ITEM002'"
            ).fetchone()["status"]
        self.assertEqual(status, "Found")

    def test_claim_requires_private_proof_photo(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item()
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        missing_photo = self.client.post(
            "/claim/ITEM001",
            data={
                "csrf_token": self.csrf(),
                "message": "I can identify the sticker.",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Upload a proof photo", missing_photo.data)

        invalid_photo = BytesIO(b"not an image")
        invalid = self.client.post(
            "/claim/ITEM001",
            data={
                "csrf_token": self.csrf(),
                "message": "I can identify the sticker.",
                "proof_image": (invalid_photo, "proof.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"not a valid supported image", invalid.data)

        response = self.submit_claim("ITEM001", "I can identify the sticker.")
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            claim = connection.execute(
                "SELECT id,proof_image_path FROM claims WHERE item_id='ITEM001'"
            ).fetchone()
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        proof_file = application.CLAIM_PROOF_FOLDER / claim["proof_image_path"]
        self.assertTrue(proof_file.is_file())
        self.assertFalse((application.UPLOAD_FOLDER / claim["proof_image_path"]).exists())
        self.assertEqual(
            self.client.get(f"/admin/claim/{claim['id']}/proof").status_code,
            403,
        )

        self.assume_user(admin_id)
        with application.database() as connection:
            connection.execute(
                "UPDATE claims SET proof_image_path='../outside.jpg' WHERE id=?",
                (claim["id"],),
            )
        self.assertEqual(
            self.client.get(f"/admin/claim/{claim['id']}/proof").status_code,
            404,
        )
        with application.database() as connection:
            connection.execute(
                "UPDATE claims SET proof_image_path=? WHERE id=?",
                (claim["proof_image_path"], claim["id"]),
            )
        proof_response = self.client.get(f"/admin/claim/{claim['id']}/proof")
        self.assertEqual(proof_response.status_code, 200)
        self.assertEqual(proof_response.mimetype, "image/jpeg")
        self.assertEqual(proof_response.headers["Cache-Control"], "private, no-store")
        proof_response.close()

    def test_existing_claim_table_migrates_for_proof_and_pickup_location(self):
        legacy_db = Path(self.tempdir.name) / "legacy.db"
        connection = sqlite3.connect(legacy_db)
        try:
            connection.execute(
                """
                CREATE TABLE claims(
                    id INTEGER PRIMARY KEY,
                    item_id TEXT NOT NULL,
                    user_id INTEGER NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Pending',
                    UNIQUE(item_id,user_id)
                )
                """
            )
            connection.execute(
                """
                INSERT INTO claims(item_id,user_id,message,status)
                VALUES('OLD001',2,'Legacy proof details','Pending')
                """
            )
            connection.commit()
        finally:
            connection.close()

        original_db = application.DB
        application.DB = legacy_db
        try:
            application.init()
        finally:
            application.DB = original_db

        connection = sqlite3.connect(legacy_db)
        try:
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(claims)")
            }
            claim = connection.execute(
                "SELECT message,proof_image_path,pickup_location,collected_at FROM claims"
            ).fetchone()
        finally:
            connection.close()
        self.assertIn("proof_image_path", columns)
        self.assertIn("pickup_location", columns)
        self.assertIn("collected_at", columns)
        self.assertEqual(claim, ("Legacy proof details", None, None, None))

    def test_admin_can_mark_any_lost_item_found_and_notify_reporter(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(status="Lost")
        with application.database() as connection:
            owner_id = connection.execute(
                "SELECT id FROM users WHERE username='owner'"
            ).fetchone()["id"]
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "admin-found-token"
        dashboard = self.client.get("/admin")
        self.assertIn(b"Mark as found", dashboard.data)
        response = self.client.post(
            "/item/ITEM001/found",
            data={"csrf_token": "admin-found-token"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(application.items.search("ITEM001")["status"], "Found")
        with application.database() as connection:
            notification = connection.execute(
                "SELECT message FROM notifications WHERE user_id=? AND item_id=?",
                (owner_id, "ITEM001"),
            ).fetchone()
        self.assertIn("marked item ITEM001 as found", notification["message"])

    def test_duplicate_claim_is_rejected(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item()
        self.client.post(
            "/logout",
            data={"csrf_token": self.csrf()},
        )

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        self.assertEqual(
            self.submit_claim("ITEM001", "It has my campus sticker").status_code,
            302,
        )
        duplicate = self.submit_claim("ITEM001", "It has my campus sticker")
        self.assertEqual(duplicate.status_code, 200)
        self.assertIn(b"You have already submitted a claim", duplicate.data)

        with application.database() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM claims WHERE item_id='ITEM001'"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_admin_can_filter_and_review_claims(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(item_id="ITEM001")
        self.add_item(item_id="ITEM002")
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        item_board = self.client.get("/")
        self.assertIn(b"View details and claim", item_board.data)
        self.assertNotIn(b"Request to claim", item_board.data)
        item_detail = self.client.get("/item/ITEM001")
        self.assertIn(b"Request to claim", item_detail.data)
        self.assertIn(
            b'name="proof_image" accept="image/jpeg,image/png,image/webp" required',
            item_detail.data,
        )
        first_claim = self.submit_claim("ITEM001", "I can identify the first item.")
        second_claim = self.submit_claim("ITEM002", "I can identify the second item.")
        self.assertEqual(first_claim.status_code, 302)
        self.assertEqual(second_claim.status_code, 302)
        self.client.post("/logout", data={"csrf_token": self.csrf()})
        self.register("secondclaimer", "SecondPass123")
        self.login("secondclaimer", "SecondPass123")
        competing_claim = self.submit_claim(
            "ITEM001",
            "I can identify the first item too.",
        )
        self.assertEqual(competing_claim.status_code, 302)
        with application.database() as connection:
            claim_ids = {
                (row["item_id"], row["username"]): row["id"]
                for row in connection.execute(
                    """
                    SELECT claims.id,claims.item_id,users.username
                    FROM claims JOIN users ON users.id=claims.user_id
                    """
                ).fetchall()
            }
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            claimer_id = connection.execute(
                "SELECT id FROM users WHERE username='claimer'"
            ).fetchone()["id"]
            second_claimer_id = connection.execute(
                "SELECT id FROM users WHERE username='secondclaimer'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "claim-review-token"

        pending = self.client.get("/admin?claim_status=Pending")
        self.assertIn(b"Showing 3 requests", pending.data)
        self.assertIn(b"I can identify the first item.", pending.data)
        self.assertIn(b"I can identify the second item.", pending.data)
        self.assertIn(b"I can identify the first item too.", pending.data)
        self.assertIn(b"Approve claim", pending.data)
        self.assertIn(b"Reject", pending.data)
        self.assertIn(b"Claimant\xe2\x80\x99s proof photo", pending.data)
        proof_url = f"/admin/claim/{claim_ids[('ITEM001', 'claimer')]}/proof"
        proof_response = self.client.get(proof_url)
        self.assertEqual(proof_response.status_code, 200)
        proof_response.close()

        response = self.client.post(
            f"/admin/claim/{claim_ids[('ITEM001', 'claimer')]}/Approved",
            data={"csrf_token": "claim-review-token"},
        )
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            status = connection.execute(
                "SELECT status FROM claims WHERE id=?",
                (claim_ids[("ITEM001", "claimer")],),
            ).fetchone()["status"]
        self.assertEqual(status, "Pending")

        response = self.client.post(
            f"/admin/claim/{claim_ids[('ITEM001', 'claimer')]}/Approved",
            data={
                "csrf_token": "claim-review-token",
                "pickup_location": "Campus security desk",
            },
        )
        self.assertEqual(response.status_code, 302)
        pending = self.client.get("/admin?claim_status=Pending")
        self.assertIn(b"Showing 1 request", pending.data)
        self.assertIn(b"I can identify the second item.", pending.data)
        self.assertNotIn(b"I can identify the first item.", pending.data)
        self.assertNotIn(b"I can identify the first item too.", pending.data)

        response = self.client.post(
            f"/admin/claim/{claim_ids[('ITEM002', 'claimer')]}/Rejected",
            data={"csrf_token": "claim-review-token"},
        )
        self.assertEqual(response.status_code, 302)

        approved = self.client.get("/admin?claim_status=Approved")
        rejected = self.client.get("/admin?claim_status=Rejected")
        pending = self.client.get("/admin?claim_status=Pending")
        self.assertIn(b"Showing 1 request", approved.data)
        self.assertIn(b"I can identify the first item.", approved.data)
        self.assertIn(b"Showing 2 requests", rejected.data)
        self.assertIn(b"I can identify the second item.", rejected.data)
        self.assertIn(b"I can identify the first item too.", rejected.data)
        self.assertIn(b"Pickup location: Campus security desk", approved.data)
        self.assertIn(b"Showing 0 requests", pending.data)

        with application.database() as connection:
            statuses = {
                (row["item_id"], row["username"]): row["status"]
                for row in connection.execute(
                    """
                    SELECT claims.item_id,claims.status,users.username
                    FROM claims JOIN users ON users.id=claims.user_id
                    """
                ).fetchall()
            }
            item_statuses = {
                row["item_id"]: row["status"]
                for row in connection.execute(
                    "SELECT item_id,status FROM items"
                ).fetchall()
            }
            notification_count = connection.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id=?",
                (claimer_id,),
            ).fetchone()[0]
            second_notification_count = connection.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id=?",
                (second_claimer_id,),
            ).fetchone()[0]
            approved_notification = connection.execute(
                """
                SELECT message FROM notifications
                WHERE user_id=? AND message LIKE '%approved%'
                """,
                (claimer_id,),
            ).fetchone()["message"]
        self.assertEqual(
            statuses,
            {
                ("ITEM001", "claimer"): "Approved",
                ("ITEM001", "secondclaimer"): "Rejected",
                ("ITEM002", "claimer"): "Rejected",
            },
        )
        self.assertEqual(item_statuses["ITEM001"], "Claimed")
        self.assertEqual(item_statuses["ITEM002"], "Found")
        self.assertEqual(notification_count, 2)
        self.assertEqual(second_notification_count, 1)
        self.assertIn("Campus security desk", approved_notification)

    def test_rejected_claim_does_not_prevent_other_students_from_claiming(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(status="Found")
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("firstclaimer", "FirstPass123")
        self.login("firstclaimer", "FirstPass123")
        self.submit_claim("ITEM001", "I can identify the sticker.")
        with application.database() as connection:
            claim_id = connection.execute(
                "SELECT id FROM claims WHERE item_id='ITEM001'"
            ).fetchone()["id"]
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "reject-then-claim-csrf"
        response = self.client.post(
            f"/admin/claim/{claim_id}/Rejected",
            data={
                "csrf_token": "reject-then-claim-csrf",
                "claim_status": "Pending",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"item remains available for other students to claim", response.data)
        self.assertEqual(application.items.search("ITEM001")["status"], "Found")

        self.client.post(
            "/logout",
            data={"csrf_token": "reject-then-claim-csrf"},
        )
        self.register("secondclaimer", "SecondPass123")
        self.login("secondclaimer", "SecondPass123")
        dashboard = self.client.get("/")
        self.assertIn(b"View details and claim", dashboard.data)
        self.assertIn(b"Request to claim", self.client.get("/item/ITEM001").data)
        self.assertEqual(
            self.submit_claim("ITEM001", "I can identify a different detail.").status_code,
            302,
        )
        with application.database() as connection:
            statuses = {
                row["username"]: row["status"]
                for row in connection.execute(
                    """
                    SELECT users.username,claims.status
                    FROM claims JOIN users ON users.id=claims.user_id
                    WHERE claims.item_id='ITEM001'
                    """
                ).fetchall()
            }
        self.assertEqual(
            statuses,
            {"firstclaimer": "Rejected", "secondclaimer": "Pending"},
        )

    def test_admin_can_delete_approved_claim_item_after_collection(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(status="Found")
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        self.submit_claim("ITEM001", "I can identify the sticker.")
        with application.database() as connection:
            claim = connection.execute(
                "SELECT id,proof_image_path FROM claims WHERE item_id='ITEM001'"
            ).fetchone()
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        proof_file = application.CLAIM_PROOF_FOLDER / claim["proof_image_path"]
        self.assertTrue(proof_file.is_file())

        response = self.client.post(
            f"/admin/claim/{claim['id']}/collected",
            data={"csrf_token": self.csrf()},
        )
        self.assertEqual(response.status_code, 403)

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "collection-csrf-token"
        response = self.client.post(
            f"/admin/claim/{claim['id']}/collected",
            data={"csrf_token": "collection-csrf-token"},
        )
        self.assertEqual(response.status_code, 302)
        with application.database() as connection:
            pending_claim = connection.execute(
                "SELECT status,collected_at FROM claims WHERE id=?",
                (claim["id"],),
            ).fetchone()
        self.assertEqual(
            (pending_claim["status"], pending_claim["collected_at"]),
            ("Pending", None),
        )

        response = self.client.post(
            f"/admin/claim/{claim['id']}/Approved",
            data={
                "csrf_token": "collection-csrf-token",
                "claim_status": "Pending",
                "pickup_location": "Campus security desk",
            },
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            "/delete/ITEM001",
            data={"csrf_token": "collection-csrf-token"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(application.items.search("ITEM001"))
        response = self.client.post(
            f"/admin/claim/{claim['id']}/delete-item",
            data={"csrf_token": "collection-csrf-token"},
        )
        self.assertEqual(response.status_code, 403)

        response = self.client.post(
            f"/admin/claim/{claim['id']}/collected",
            data={
                "csrf_token": "collection-csrf-token",
                "claim_status": "Approved",
            },
        )
        self.assertEqual(response.status_code, 302)
        collected = self.client.get("/admin?claim_status=Collected")
        self.assertIn(b"Collected (1)", collected.data)
        self.assertIn(b"Delete collected item", collected.data)
        with application.database() as connection:
            collected_at = connection.execute(
                "SELECT collected_at FROM claims WHERE id=?",
                (claim["id"],),
            ).fetchone()["collected_at"]
        self.assertIsNotNone(collected_at)

        response = self.client.post(
            f"/admin/claim/{claim['id']}/delete-item",
            data={
                "csrf_token": "collection-csrf-token",
                "claim_status": "Collected",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(application.items.search("ITEM001"))
        self.assertFalse(proof_file.exists())
        with application.database() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM claims WHERE id=?",
                    (claim["id"],),
                ).fetchone()[0],
                0,
            )

    def test_admin_can_delete_rejected_claim_without_deleting_item(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item(status="Found")
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        self.submit_claim("ITEM001", "I can identify the sticker.")
        with application.database() as connection:
            claim = connection.execute(
                "SELECT id,proof_image_path FROM claims WHERE item_id='ITEM001'"
            ).fetchone()
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
            claimer_id = connection.execute(
                "SELECT id FROM users WHERE username='claimer'"
            ).fetchone()["id"]
        proof_file = application.CLAIM_PROOF_FOLDER / claim["proof_image_path"]

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "reject-claim-csrf"
        response = self.client.post(
            f"/admin/claim/{claim['id']}/Rejected",
            data={"csrf_token": "reject-claim-csrf", "claim_status": "Pending"},
        )
        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as session:
            session["uid"] = claimer_id
        response = self.client.post(
            f"/admin/claim/{claim['id']}/delete-rejected",
            data={"csrf_token": "reject-claim-csrf"},
        )
        self.assertEqual(response.status_code, 403)

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
        rejected = self.client.get("/admin?claim_status=Rejected")
        self.assertIn(b"Delete rejected claim", rejected.data)
        response = self.client.post(
            f"/admin/claim/{claim['id']}/delete-rejected",
            data={
                "csrf_token": "reject-claim-csrf",
                "claim_status": "Rejected",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(proof_file.exists())
        self.assertEqual(application.items.search("ITEM001")["status"], "Found")
        with application.database() as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT id FROM claims WHERE id=?",
                    (claim["id"],),
                ).fetchone()
            )

    def test_admin_can_clear_legacy_claim_with_missing_item(self):
            self.register()
            self.login()
            with application.database() as connection:
                student_id = connection.execute(
                    "SELECT id FROM users WHERE username='student'"
                ).fetchone()["id"]
                admin_id = connection.execute(
                    "SELECT id FROM users WHERE role='admin'"
                ).fetchone()["id"]
            connection = sqlite3.connect(application.DB)
            try:
                connection.execute("PRAGMA foreign_keys=OFF")
                cursor = connection.execute(
                    """
                    INSERT INTO claims
                        (item_id,user_id,message,status,proof_image_path,pickup_location)
                    VALUES(?,?,?,?,?,?)
                    """,
                    (
                        "MISSING001",
                        student_id,
                        "Legacy claim",
                        "Approved",
                        "missing-proof.jpg",
                        "Campus security desk",
                    ),
                )
                claim_id = cursor.lastrowid
                connection.commit()
            finally:
                connection.close()

            with self.client.session_transaction() as session:
                session["uid"] = admin_id
                session["csrf_token"] = "orphan-claim-csrf"
            queue = self.client.get("/admin?claim_status=Approved")
            self.assertIn(b"The item report for this claim no longer exists", queue.data)
            self.assertIn(b"Remove stale request", queue.data)
            self.assertIn(b"The saved proof photo is unavailable", queue.data)
            self.assertNotIn(b"Proof photo submitted by", queue.data)
            self.assertNotIn(b"Mark as collected", queue.data)

            response = self.client.post(
                f"/admin/claim/{claim_id}/collected",
                data={
                    "csrf_token": "orphan-claim-csrf",
                    "claim_status": "Approved",
                },
                follow_redirects=True,
            )
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"item report no longer exists", response.data)

            response = self.client.post(
                f"/admin/claim/{claim_id}/clear-orphaned",
                data={
                    "csrf_token": "orphan-claim-csrf",
                    "claim_status": "Approved",
                },
            )
            self.assertEqual(response.status_code, 302)
            with application.database() as connection:
                self.assertIsNone(
                    connection.execute(
                        "SELECT id FROM claims WHERE id=?",
                        (claim_id,),
                    ).fetchone()
                )

    def test_public_search_supports_status_and_category_filters(self):
        self.register()
        self.login()
        self.add_item("ITEM001", status="Found")

        matching = self.client.get(
            "/search?q=blue&status=Found&category=Electronics"
        )
        rejected_status = self.client.get(
            "/search?q=blue&status=Lost&category=Electronics"
        )
        rejected_category = self.client.get(
            "/search?q=blue&status=Found&category=Clothing%20%26%20Accessories"
        )

        self.assertEqual(matching.status_code, 200)
        self.assertIn(b"Blue laptop", matching.data)
        self.assertIn(b'name="status"', matching.data)
        self.assertIn(b'name="category"', matching.data)
        self.assertNotIn(b"Blue laptop", rejected_status.data)
        self.assertNotIn(b"Blue laptop", rejected_category.data)

    def test_future_report_dates_are_rejected(self):
        self.register()
        self.login()
        response = self.client.post(
            "/add",
            data={
                "csrf_token": self.csrf(),
                "item_id_mode": "manual",
                "item_id": "ITEMFUTURE",
                "name": "Future report",
                "category": "Electronics",
                "status": "Lost",
                "description": "A report with an invalid future date",
                "location": "Library",
                "date_reported": "2099-12-31",
                "contact": "09171234567",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"valid date that is not in the future", response.data)
        with application.database() as connection:
            row = connection.execute(
                "SELECT item_id FROM items WHERE item_id='ITEMFUTURE'"
            ).fetchone()
        self.assertIsNone(row)

    def test_hash_table_resize_and_delete(self):
        from data_structures import HashTable

        table = HashTable(capacity=2)
        for index in range(20):
            record = {"item_id": f"I{index}", "name": str(index)}
            table.insert(record["item_id"], record)
        self.assertGreater(table.capacity, 2)
        self.assertEqual(table.delete("I5")["name"], "5")
        self.assertIsNone(table.search("I5"))

    def test_item_photo_is_validated_normalized_and_persisted(self):
        self.register()
        self.login()
        photo = BytesIO()
        Image.new("RGB", (20, 12), color="navy").save(photo, format="PNG")
        photo.seek(0)

        response = self.add_item(photo=(photo, "item.png"))
        self.assertEqual(response.status_code, 302)
        record = application.items.search("ITEM001")
        self.assertTrue(record["image_path"].startswith("uploads/"))
        stored_file = application.UPLOAD_FOLDER / Path(record["image_path"]).name
        self.assertTrue(stored_file.is_file())
        detail = self.client.get("/item/ITEM001")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(record["image_path"].encode(), detail.data)
        self.assertNotIn(b"No photo was added to this report.", detail.data)
        with Image.open(stored_file) as saved_image:
            self.assertEqual(saved_image.format, "JPEG")

        with application.database() as connection:
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "admin-photo-edit-token"
        response = self.client.post(
            "/edit/ITEM001",
            data={
                "csrf_token": "admin-photo-edit-token",
                "name": "Blue laptop",
                "category": "Electronics",
                "status": "Found",
                "description": "Blue laptop with campus sticker",
                "location": "Library",
                "date_reported": "2026-11-28",
                "contact": "09171234567",
                "remove_photo": "yes",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(application.items.search("ITEM001")["image_path"])
        self.assertFalse(stored_file.exists())

    def test_invalid_item_photo_is_rejected(self):
        self.register()
        self.login()
        response = self.add_item(photo=(BytesIO(b"not an image"), "fake.png"))
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(application.items.search("ITEM001"))

    def test_failed_image_write_cleans_temporary_upload(self):
        self.register()
        self.login()
        photo = BytesIO()
        Image.new("RGB", (20, 12), color="navy").save(photo, format="PNG")
        photo.seek(0)

        with patch.object(application.os, "replace", side_effect=OSError("disk full")):
            response = self.add_item(photo=(photo, "item.png"))

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"The image could not be saved", response.data)
        self.assertIsNone(application.items.search("ITEM001"))
        self.assertEqual(list(application.UPLOAD_FOLDER.iterdir()), [])

    def test_admin_dashboard_includes_photo_review_and_filters(self):
        self.register()
        self.login()
        photo = BytesIO()
        Image.new("RGB", (20, 12), color="navy").save(photo, format="PNG")
        photo.seek(0)
        self.add_item(photo=(photo, "item.png"))

        with self.client.session_transaction() as session:
            with application.database() as connection:
                session["uid"] = connection.execute(
                    "SELECT id FROM users WHERE role='admin'"
                ).fetchone()["id"]
            session["csrf_token"] = "dashboard-csrf"
        response = self.client.get("/admin?item_status=Found&q=laptop")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Claim review queue", html)
        self.assertIn("No claim requests yet.", html)
        self.assertIn("Reports with a photo", html)
        self.assertIn("Blue laptop", html)
        self.assertIn("uploads/", html)
        self.assertIn('action="/delete/ITEM001"', html)
        self.assertIn("Delete report", html)

        deletion = self.client.post(
            "/delete/ITEM001",
            data={"csrf_token": "dashboard-csrf"},
        )
        self.assertEqual(deletion.status_code, 302)
        self.assertEqual(deletion.headers["Location"], "/admin#reports")
        self.assertIsNone(application.items.search("ITEM001"))

    def test_admin_can_mark_item_claimed_and_close_pending_claims(self):
        self.register("owner", "OwnerPass123")
        self.login("owner", "OwnerPass123")
        self.add_item()
        self.client.post("/logout", data={"csrf_token": self.csrf()})

        self.register("claimer", "ClaimerPass123")
        self.login("claimer", "ClaimerPass123")
        self.submit_claim(
            "ITEM001",
            "I can identify the sticker on it",
        )
        with application.database() as connection:
            owner_id = connection.execute(
                "SELECT id FROM users WHERE username='owner'"
            ).fetchone()["id"]
            claimer_id = connection.execute(
                "SELECT id FROM users WHERE username='claimer'"
            ).fetchone()["id"]
            admin_id = connection.execute(
                "SELECT id FROM users WHERE role='admin'"
            ).fetchone()["id"]

        with self.client.session_transaction() as session:
            session["uid"] = admin_id
            session["csrf_token"] = "admin-action-token"

        response = self.client.post(
            "/admin/item/ITEM001/claimed",
            data={"csrf_token": "admin-action-token"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(application.items.search("ITEM001")["status"], "Claimed")
        with application.database() as connection:
            claim_status = connection.execute(
                "SELECT status FROM claims WHERE item_id='ITEM001'"
            ).fetchone()["status"]
            notifications = connection.execute(
                "SELECT user_id,message FROM notifications WHERE item_id='ITEM001'"
            ).fetchall()
        self.assertEqual(claim_status, "Rejected")
        self.assertEqual({row["user_id"] for row in notifications}, {owner_id, claimer_id})
        self.assertTrue(any("marked as claimed" in row["message"] for row in notifications))


if __name__ == "__main__":
    unittest.main()
