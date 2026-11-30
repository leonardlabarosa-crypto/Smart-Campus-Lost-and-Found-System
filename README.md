# Smart Campus Lost and Found

Install dependencies with `python -m pip install -r requirements.txt`, run `python app.py`, and open http://127.0.0.1:5000.

On the student dashboard, open a Found report from the campus item board to see its details and submit a claim. Claiming is handled from the report rather than a separate duplicate list.

Students, faculty, and staff choose their campus category during registration and share the same reporting, browsing, and claiming permissions. Administrators remain a separate privileged role. All account types can view their profile and change their password after confirming their current password. New passwords must be at least 8 characters and include an uppercase letter and a number. Forgot-password recovery supports email reset links and admin-issued one-time passwords for campus accounts. Email recovery requires an account email and configured SMTP settings. Administrators can remove accounts from the admin dashboard; removing an account also deletes its item reports, claims, notifications, reset tokens, and uploaded report/proof photos. Administrators cannot remove their own account, and the final administrator cannot be removed. Students, faculty, and staff can report lost and found items, optionally attach an item photo, receive possible-match notifications, and claim Found reports they do not own by submitting a message and required proof photo. Each report requires a unique Item ID; IDs cannot be `N/A`, and duplicate IDs are rejected. Student reports and existing reports migrated from earlier versions remain hidden until an administrator approves them from the report review queue. Rejected reports are retained as hidden records. Admin-created reports are published immediately. Claim proof images are stored outside the public static directory and only administrators can view them. Any campus user can mark an approved Lost report as Found when they have physically found the item; the original reporter is notified. Administrators can also mark approved Lost reports as Found. Only administrators can edit or delete reports. Administrators can filter claims by Pending, Approved, Rejected, or Collected status, compare the submitted proof with the item photo, and approve or reject pending requests. Rejecting a claim request leaves an approved Found item available for other campus users to claim. Administrators can delete rejected claim requests without deleting the associated item report. Approval requires a pickup location, which is sent to the claimant; it also marks the item as claimed and closes other pending claims for it. After the owner picks up an approved item, an administrator can mark the claim as collected and then delete the item report and its claim history. Administrators can also search/filter reports and inspect uploaded item photos. Accounts, reports, claims, and notifications are stored in SQLite (`campus.db`). Report records are also indexed in memory by the custom Hash Table + Singly Linked List implementation.

Uploaded photos are checked as real JPEG, PNG, or WebP images, resized/re-encoded as JPEG, and saved under `static/uploads`. The upload limit is 5 MB per request.

## Configuration

Set these environment variables before starting the app:

- `SECRET_KEY`: required in production; must remain stable across restarts.
- `SESSION_COOKIE_SECURE=true` when serving over HTTPS.
- `ADMIN_USERNAME`: administrator login name.
- `ADMIN_PASSWORD`: a strong administrator password.
- `FLASK_DEBUG=true` enables debug mode for local development only.
- `PUBLIC_BASE_URL`: the public site URL used in password reset links.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_USE_TLS`: outgoing email server settings.
- `SMTP_FROM_EMAIL`: sender address for password reset messages.

New registrations require an email address. Existing users should add a recovery email on their Profile page. Reset links expire after 30 minutes and can only be used once. If email delivery is not configured, administrators can issue a temporary password to a student from the admin dashboard; the student is required to change it after signing in.

The values below are examples, not working credentials. Replace every `replace-*` and `your-*` value before running the commands. Set `ADMIN_PASSWORD` to the password you want to use, then run `python app.py` in the same PowerShell window; startup sets that password on the `ADMIN_USERNAME` account. Environment variables set this way apply only to that PowerShell window.

Example PowerShell:

```powershell
$env:SECRET_KEY="replace-with-a-long-random-value"
$env:ADMIN_USERNAME="admin"
$env:ADMIN_PASSWORD="replace-with-a-strong-password"
$env:SESSION_COOKIE_SECURE="false"
$env:PUBLIC_BASE_URL="http://127.0.0.1:5000"
$env:SMTP_HOST="smtp.example.edu"
$env:SMTP_PORT="587"
$env:SMTP_USERNAME="your-smtp-user"
$env:SMTP_PASSWORD="your-smtp-password"
$env:SMTP_USE_TLS="true"
$env:SMTP_FROM_EMAIL="lostfound@example.edu"
python app.py
```

When `ADMIN_PASSWORD` is set, startup updates the existing account's password to that value. Restart the app after changing it.

Existing databases created before environment-password support retain their original admin password until `ADMIN_PASSWORD` is set. The original project default was `Admin123!`; change it immediately.

On first startup, the app migrates legacy records from `items.json` into SQLite when no SQLite item records exist. JSON is no longer a runtime data store.

## Tests

```powershell
python -m unittest discover -s tests -p "test_*.py"
```
