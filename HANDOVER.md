# Handover Note – Flask Enquiry Application

## 1. Project Overview

This project contains a security-reviewed and patched Flask enquiry application for a fictional coaching institute.

The application allows students to submit enquiry details and provides an authenticated admin page to view stored enquiries.

## 2. Files Included

- `app.py` – Patched Flask application.
- `original_app.py` – Original vulnerable application for comparison.
- `tests/test_security.py` – Automated security regression tests.
- `README.md` – Installation and usage instructions.
- `FINDINGS.md` – Security findings and remediation details.
- `AI_LOG.md` – AI-use and fact-checking log.
- `evidence/` – Screenshots of local test execution.

## 3. Security Improvements

The patched application includes:

- Parameterized SQL queries.
- Environment-based secret configuration.
- CSRF protection.
- Admin authentication using an authorization header.
- HTML escaping.
- Input validation.
- IP-based and per-phone rate limits.
- Reduced personal information in logs.
- Contact permission checks.
- Configurable data retention and cleanup.

## 4. Verification

The patched application was tested locally using Python unittest.

Command:

```bash
python -m unittest discover -s tests -v
```

Result: All 12 regression tests passed.

All test information was fictional. The SMS integration was stubbed, and no real SMS messages were sent.

## 5. Deployment Requirements

Before production use:

1. Configure strong secret values through environment variables.
2. Enable HTTPS.
3. Replace the SMS stub with a properly secured SMS provider integration.
4. Use a shared production-grade rate limiter.
5. Schedule the retention cleanup process.
6. Review privacy notices and applicable legal requirements.
7. Perform an additional security review before collecting real student information.

## 6. Repository

GitHub repository:

https://github.com/aashithakkar14-hue/flask-security-capstone

## 7. Final Status

The patched application and its 12 security regression tests have been completed and verified locally.

The project is prepared as a security-remediation demonstration. Production deployment requires the additional steps listed above.