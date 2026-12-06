# Smart Campus Lost and Found

Install dependencies with `python -m pip install -r requirements.txt`. For local development in PowerShell, run `$env:FLASK_DEBUG="true"` and then `python app.py`; open http://127.0.0.1:5000. Non-debug startup requires a configured secret key.

On the student dashboard, open a Found report from the campus item board to see its details and submit a claim. Claiming is handled from the report rather than a separate duplicate list.

## Dashboard, search, claims, and notifications

The student dashboard provides separate Lost and Found report shortcuts, recent campus reports, the signed-in user's own reports, claim history, and possible matches. Claims show Pending, Approved, Rejected, or Collected, along with recorded update times, pickup locations, and rejection explanations. Existing claim rows without historical timestamps display that the date was not recorded rather than inventing one.

The campus board searches real published database reports by item name or ID, and combines Lost/Found status, category, and newest/oldest filters. Notification links open the related report or the matching claim-history entry and mark that user's notification read; the navigation badge shows unread updates. The navigation menu, forms, item cards, claim controls, and administrator tables adapt to small screens.

The claim-history migration is additive: it adds `claims.created_at`, `claims.updated_at`, and `claims.rejection_reason` when absent. New submissions and administrator decisions populate these fields. Existing account, report, claim, notification, and upload data is retained.

Students, faculty, and staff choose their campus category during registration and share the same reporting, browsing, and claiming permissions. Administrators remain a separate privileged role. Registration requires contact details in addition to the account's recovery email. Contact details must be either a Philippine mobile number (`09171234567`, `+639171234567`, or `639171234567`) or a Gmail address; phone numbers are stored as `+639XXXXXXXXX` and Gmail addresses are lowercased. The same contact validation applies to item reports, found-item handoffs, and profile contact updates. Contact validation checks format only; Gmail ownership is not verified for contact details. All account types can change their username and password from their profile after confirming their current password. Usernames must be 3-50 letters. New passwords must be at least 8 characters and include an uppercase letter and a number. Forgot-password recovery supports email reset links and admin-issued one-time passwords for campus accounts. Email recovery requires an account email and configured SMTP settings. Administrators can remove accounts from the admin dashboard; removing an account also deletes its item reports, claims, notifications, reset tokens, and uploaded report/proof photos. Administrators cannot remove their own account, and the final administrator cannot be removed. Students, faculty, and staff can report lost and found items, optionally attach an item photo, receive possible-match notifications, and claim Found reports they do not own by submitting a message and required proof photo. The student dashboard and item detail pages show up to five approved reports with the opposite Lost/Found status, ranked by similarity in item name, category, description, location, and date; suggestions show which details matched and do not expose contact information. Each report requires a unique Item ID; IDs cannot be `N/A`, and duplicate IDs are rejected. Student reports and existing reports migrated from earlier versions remain hidden until an administrator approves them from the report review queue. Rejected reports are retained as hidden records. Admin-created reports are published immediately. Claim proof images are stored outside the public static directory and only administrators can view them. Any campus user can mark an approved Lost report as Found when they have physically found the item; the original reporter is notified. Administrators can also mark approved Lost reports as Found. Only administrators can edit or delete reports. Administrators can filter claims by Pending, Approved, Rejected, or Collected status, compare the submitted proof with the item photo, and approve or reject pending requests. Rejecting a claim request leaves an approved Found item available for other campus users to claim. Administrators can delete rejected claim requests without deleting the associated item report. Approval requires a pickup location, which is sent to the claimant; it also marks the item as claimed and closes other pending claims for it. After the owner picks up an approved item, an administrator can mark the claim as collected and then delete the item report and its claim history. Administrators can also search/filter reports and inspect uploaded item photos. Accounts, reports, claims, and notifications are stored in SQLite (`campus.db`). Report records are also indexed in memory by the custom Hash Table + Singly Linked List implementation.

Uploaded photos are checked as real JPEG, PNG, or WebP images, resized/re-encoded as JPEG, and saved under `static/uploads`. The upload limit is 5 MB per request.

Automatic matching compares approved Lost and Found reports using item name, category, meaningful description-word overlap, location, and report date. Suggestions with a score of 3/10 or higher appear in the existing dashboard and item details; score alone never approves a claim. Administrators can confirm or dismiss a suggestion; dismissal removes it from user suggestions and cancels any unsent email. Email alerts are queued only for stronger matches (at least 6/10, two meaningful description words in common, and a matching category or location), and are sent only to the lost-report owner after their Gmail recovery address is verified. Emails contain a sign-in link, not item descriptions or contact details. Existing claims still require administrator review. Match email records use a unique lost/found pair, and delivery status is visible to administrators.

## Configuration

Set these environment variables before starting the app:

- `SECRET_KEY`: required outside local debug mode; must be a non-placeholder value of at least 32 characters and remain stable across restarts.
- `SESSION_COOKIE_SECURE`: defaults to `true` outside debug mode; set it to `false` only for local HTTP development.
- `CAMPUS_DB_PATH`: optional absolute path override for isolated testing. Leave it unset in production unless intentionally changing the database location.
- `ADMIN_USERNAME`: optional administrator login name to manage at startup. If omitted, an existing admin's current username is kept; a fresh database uses `admin`.
- `ADMIN_PASSWORD`: a strong administrator password.
- `FLASK_DEBUG=true` enables debug mode for local development only.
- `PUBLIC_BASE_URL`: the public site URL used in password reset and email verification links.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_USE_TLS`: outgoing email server settings.
- `SMTP_FROM_EMAIL`: sender address for password reset, verification, and match messages.

New registrations require an account email and valid contact details. Existing users can add or update contact details and a recovery email separately on their Profile page. A Gmail recovery address is unverified until the user requests and opens a verification link from their profile; links expire after 24 hours. New and migrated accounts start unverified. Only verified Gmail recovery addresses receive match email alerts. Password reset links expire after 30 minutes and can only be used once. If email delivery is not configured, administrators can issue a temporary password to a student from the admin dashboard; the student is required to change it after signing in.

The values below are examples, not working credentials. Replace every `replace-*` and `your-*` value before running the commands. Set `ADMIN_PASSWORD` to the password you want to use, then run `python app.py` in the same PowerShell window; startup sets that password on the `ADMIN_USERNAME` account. Environment variables set this way apply only to that PowerShell window.

Example PowerShell:

```powershell
$env:SECRET_KEY="replace-with-a-long-random-value"
$env:ADMIN_USERNAME="admin"
$env:ADMIN_PASSWORD="replace-with-a-strong-password"
$env:SESSION_COOKIE_SECURE="false"
$env:PUBLIC_BASE_URL="http://127.0.0.1:5000"
$env:SMTP_HOST="smtp.gmail.com"
$env:SMTP_PORT="587"
$env:SMTP_USERNAME="your-account@gmail.com"
$env:SMTP_PASSWORD="your-google-app-password"
$env:SMTP_USE_TLS="true"
$env:SMTP_FROM_EMAIL="your-account@gmail.com"
python app.py
```

For Gmail SMTP, enable 2-Step Verification on the sending Google account and create an App Password. Put that App Password in `SMTP_PASSWORD`; do not use your normal Google password. Keep SMTP credentials in the deployment environment, never in source control. For production, use the HTTPS site URL as `PUBLIC_BASE_URL`.

Match emails are stored in a database-backed queue so report submission and claim review do not depend on Gmail availability. Run `app.process_pending_match_emails()` periodically with a PythonAnywhere scheduled task, using the same project directory, virtual environment, and environment variables as the web app. Example command (replace the placeholders):

```text
cd /home/<username>/Smart-Campus-Lost-and-Found-System && /home/<username>/.virtualenvs/<venv-name>/bin/python -c "import app; print(app.process_pending_match_emails())"
```

In local development, run the same `python -c "import app; print(app.process_pending_match_emails())"` command from the project directory to process queued emails. Delivery failures are logged without exposing recipient addresses, marked failed, and can be retried by an administrator after fixing SMTP settings. If a scheduled task is unavailable, queued match emails remain pending until the worker command is run.

When `ADMIN_PASSWORD` is set, startup updates the existing account's password to that value. Restart the app after changing it. On a fresh database with no `ADMIN_PASSWORD`, startup creates an administrator with an undisclosed random password; configure `ADMIN_PASSWORD` and restart to make the account usable. The generated password is never written to logs. Use the administrator's current username on the login page; login uses the account username, not its recovery email. If you have explicitly configured `ADMIN_USERNAME` or `ADMIN_PASSWORD`, update or remove those environment variables after changing them in your profile, or startup will continue applying the configured values.

Existing databases created before environment-password support retain their existing admin password until `ADMIN_PASSWORD` is set. Set `ADMIN_PASSWORD` and restart the app to change it; do not rely on any legacy default credentials.

On first startup, the app migrates legacy records from `items.json` into SQLite when no SQLite item records exist. JSON is no longer a runtime data store. SQLite is the source of truth for report reads; the custom Hash Table remains an in-memory matching index.

The matching feature uses a safe additive migration: it adds `users.email_verified` with a default of false, creates one-time email-verification tokens, and creates a unique Lost/Found pair queue with match scores and email-delivery status. Existing accounts, reports, claims, and notifications are preserved; existing emails must be verified before match alerts are sent.

## Security protections

Passwords are stored as Werkzeug hashes. Successful login renews the session and rotates its CSRF token; session cookies have a 12-hour lifetime. Password changes and resets invalidate other sessions for that account. Existing sessions are invalidated once when the additive security migration runs, so users must sign in again.

Login throttling allows up to 10 failed attempts per source IP and IP/username pair in 15 minutes; password-recovery requests are limited to 5 per source IP in 30 minutes. SQLite keeps these limits shared across PythonAnywhere worker processes. Only keyed hashes of rate-limit scopes are stored, not raw usernames or IP addresses. Security logs record event type and endpoint, not passwords, tokens, email addresses, or raw IP addresses. Dynamic responses are marked `no-store`; claim-proof files remain outside `static`, are served only through an admin-authorized route, and receive owner-only filesystem permissions on POSIX deployments.

These are layered protections, not a guarantee against breaches. SQLite data and backups are not encrypted by the app, and MFA is not implemented; restrict database, upload, backup, and WSGI-config file access, keep private backups, use unique administrator credentials, and consider adding MFA before handling highly sensitive data.

Security migration changes are additive: `users.auth_version` is added with a default and existing accounts receive a new version to revoke old sessions; a `login_attempts` table stores temporary throttle state. No account password, report, claim, notification, or uploaded file is deleted or replaced.

### PythonAnywhere deployment and migration safety

Before the first reload of the updated code, create a private SQLite backup outside the project directory. For example, from a PythonAnywhere Bash console, replace the database path with its current production location; the timestamp makes each backup a new file:

```bash
DB_PATH="/home/your-username/Smart-Campus-Lost-and-Found-System/campus.db"
BACKUP_PATH="$HOME/campus.db.before-security-$(date -u +%Y%m%dT%H%M%SZ).sqlite3"
DB_PATH="$DB_PATH" BACKUP_PATH="$BACKUP_PATH" python -c 'import os,sqlite3; source=sqlite3.connect(os.environ["DB_PATH"]); backup=sqlite3.connect(os.environ["BACKUP_PATH"]); source.backup(backup); backup.close(); source.close()'
```

Keep the backup private and verify that the command completed before reloading. The migration runs during app initialization and only adds the column/table described above. For rollback, the previous app code can safely ignore these additive schema elements; no database restore is needed. If a restore is necessary, stop the app first and understand that restoring the snapshot discards writes made after that snapshot.

No new packages or WSGI entry-point changes are required. Install the existing dependencies in the PythonAnywhere virtual environment with `pip install -r requirements.txt`. Keep `SECRET_KEY`, SMTP credentials, and any `ADMIN_PASSWORD` in PythonAnywhere environment configuration or its private WSGI configuration file, never in the repository. The app does not load `.env` files by itself. Set `FLASK_DEBUG=false`, `SESSION_COOKIE_SECURE=true`, and a stable, random `SECRET_KEY` of at least 32 characters. Keep the existing WSGI application import pointing to this project's `app` module, then reload the web app after setting variables and installing code. Leave `CAMPUS_DB_PATH` unset to keep using the existing `campus.db`.

The sample `.env.example` uses `SESSION_COOKIE_SECURE=true`. For local HTTP development only, set `FLASK_DEBUG=true` and `SESSION_COOKIE_SECURE=false`; the app refuses an insecure-cookie setting when debug mode is off. On production HTTPS, keep the secure-cookie setting enabled. Review PythonAnywhere's static-file mappings to ensure they serve only `static/`, never the project root or `claim_proofs/`.

## Error handling

The app validates form inputs on the server and in the browser where applicable. HTTP errors (400, 403, 404, 405, 409, and 413) and unexpected server errors use a branded, non-technical error page; unexpected errors are logged server-side without exposing tracebacks or database details to users. Uploads are validated and written atomically so failed writes do not leave partial files or records. Keep `FLASK_DEBUG` unset or `false` in production.

## Tests

```powershell
$testDb = Join-Path $env:TEMP ("campus-security-" + [guid]::NewGuid().ToString("N") + ".db")
$env:CAMPUS_DB_PATH = $testDb
python -m unittest discover -s tests -p "test_*.py"
Remove-Item -LiteralPath $testDb
Remove-Item Env:CAMPUS_DB_PATH
```
#   C a m p u s _ S m a r t _ L o s t _ A n d _ F o u n d _ S y s t e m  
 