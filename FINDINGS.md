# Owner summary (plain language)

Anyone on the internet could, until now, have read or changed your enquiry data, and could have made your app send thousands of SMS at your cost. Fix in this order:

1. **Today: change the SMS API key and stop using the admin link** shared on the counsellors' WhatsApp group. Anyone who has ever seen that link has access. Set a new admin password and keep it out of chat groups.
2. **Deploy the patched code.** It closes the ways attackers could steal or alter data and take over the admin page.
3. **Add a short notice to the form** saying what you collect, why (to call back about courses), who sees it, and how to ask for deletion.
4. **Delete old enquiries** on a schedule (the patch includes this; run it daily).
5. **Watch your SMS bill** for odd spikes.

# Findings

| ID | Title | Severity (reason) | Evidence | Fix | Test |
|---|---|---|---|---|---|
| F1 | SQL injection (insert and search) | Critical: attacker controls the database | one POST inserts 3 rows; `OR 1=1` returns all | `?` placeholders | `test_F1_*` |
| F2 | Secrets in source | High: already exposed | grep of source | env vars, no defaults | `test_F2` |
| F3 | Template injection and stored XSS on admin page | Critical: leaks `secret_key`, can lead to code execution | `{{7*7}}` renders as 49 | pass data as variables | `test_F3_*` |
| F4 | Admin key in URL | High: shared on WhatsApp | `?key=admin123` returns 200 | header token, constant-time compare | `test_F4` |
| F5 | Unlimited SMS sends | High: direct cost and abuse of third parties | no 429; 6 SMS for one number | IP limit and per-phone cap | `test_F5_*` |
| F6 | No input validation | Medium | letters accepted as phone | validate phone, name, course | `test_F6` |
| F7 | PII in logs | Medium | phone in log output | log the ID only | `test_F7` |
| F8 | No notice or consent text | Medium: good practice; s.7(a) may cover callbacks (DPDP ss.5-6) | form accepted without consent | consent flag and timestamp | `test_F8` |
| F9 | No retention | Medium (DPDP s.8(7)) | no deletion existed | `purge_old()` | `test_F9` |
