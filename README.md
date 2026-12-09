# Flask Enquiry Application – Security Capstone

## 1. Project Overview

This project reviews and improves the security of a fictional coaching institute's student enquiry application.

Students can submit their name, phone number and course of interest. The application stores enquiry details locally and includes an admin page to view enquiries.

The original application contained several security weaknesses. A patched version was developed and tested to address these issues.

**All data is fictional. Testing is performed locally. No real SMS messages are sent.**

## 2. Technologies Used

- Python
- Flask
- SQLite
- HTML
- Python unittest

## 3. Project Files

| File | Purpose |
|---|---|
| `original_app.py` | Original vulnerable application |
| `app.py` | Security-patched application |
| `tests/test_security.py` | Security regression tests |
| `FINDINGS.md` | Security audit findings and remediation |
| `AI_LOG.md` | AI usage and fact-checking record |
| `evidence/` | Screenshots of local testing |

## 4. Security Improvements

The patched application includes:

1. Parameterized SQL queries to prevent SQL injection.
2. Environment-based configuration for secrets.
3. CSRF protection for enquiry submissions.
4. HTML escaping to prevent stored cross-site scripting.
5. Secure admin authentication using an authorization header.
6. Rate limiting to reduce repeated submissions.
7. Phone number validation.
8. Reduced personal information in application logs.
9. Contact permission checks.
10. Configurable data-retention cleanup.

## 5. Installation

Install Python and Flask.

```bash
pip install flask
```

Set the required environment variables before starting the patched application.

Windows Command Prompt:

```cmd
set SECRET_KEY=your-local-secret
set ADMIN_TOKEN=your-local-admin-token
set SMS_API_KEY=test-sms-key
python app.py
```

Use test credentials only for local testing. Configure secure production secrets separately.

## 6. Running the Application

Start the patched application:

```bash
python app.py
```

Open the local address displayed in your terminal.

The application uses a local SQLite database.

## 7. Running Security Tests

From the project root, run:

```bash
python -m unittest discover -s tests -v
```

The patched application should pass all 12 security regression tests.

The tests cover SQL injection, secret handling, template injection, stored XSS, admin authentication, rate limiting, phone validation, logging, consent and data retention.

## 8. Test Evidence

Screenshots of the successful local regression test execution are included in the `evidence/` folder.

The test suite uses fictional data and does not send network requests.

## 9. Important Limitations

- The SMS integration is a stub and does not send actual messages.
- The in-memory rate limiter is intended for local demonstration, not multi-worker production deployment.
- Production deployment requires HTTPS, secure secret management, a shared rate limiter, scheduled retention cleanup and further security review.

## 10. Conclusion

The project demonstrates how security weaknesses in a basic Flask enquiry application can be identified, fixed and verified through automated regression testing.