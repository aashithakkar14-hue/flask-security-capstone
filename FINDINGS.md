# Security Audit Findings – Flask Enquiry Application

## 1. Owner Summary (Plain Language)

The original enquiry application contained several security weaknesses that could expose student information, allow unauthorized database changes and make the admin page accessible to people who knew its hardcoded access key.

The original application also contained a hardcoded SMS credential and logged personal information. Its SMS integration was a stub, so actual SMS delivery and financial impact were not verified.

The following actions are recommended:

1. **Protect credentials:** Replace any real credentials that were ever used in the original source code. Keep admin tokens and API keys outside the source code.
2. **Deploy the patched application:** Use the updated application with parameterized database queries, CSRF protection, input validation and admin authentication.
3. **Improve the privacy notice:** Clearly explain what personal information is collected, why it is collected, who can access it and how individuals can exercise their rights.
4. **Apply data retention:** Run the retention cleanup regularly and retain information only as long as necessary, subject to applicable legal requirements.
5. **Monitor activity:** Review application logs, access attempts and SMS-provider usage for unusual activity.
6. **Review production readiness:** Configure HTTPS, secure environment variables, production-grade rate limiting and a real retention scheduler before deployment.

The patched application was tested locally using fictional data. The regression test suite passed all 12 tests.

## 2. Security Findings

| ID | Finding | Severity | Evidence from original application | Remediation | Regression test |
|---|---|---|---|---|---|
| F1 | SQL Injection | Critical | User-controlled values were inserted into SQL statements using string formatting. The admin search also directly included the search query in SQL. | Replaced dynamic SQL with parameterized queries. | `test_F1_sqli_insert`, `test_F1_sqli_search` |
| F2 | Hardcoded Secrets | High | The original source contained a Flask secret key, an SMS API key and an admin password. | Moved secrets into environment-based configuration. | `test_F2_no_secrets_in_source` |
| F3 | Server-Side Template Injection and Stored XSS | Critical | The admin route constructed HTML using database values and passed the resulting string to `render_template_string()`. User-controlled template expressions could be evaluated, and HTML content could execute as script. | Used a fixed Jinja template with dynamic values passed as variables, allowing automatic HTML escaping. | `test_F3_ssti_not_evaluated`, `test_F3_stored_xss_escaped` |
| F4 | Admin Authentication Through URL Parameter | High | The original admin route accepted a hardcoded key through the URL query parameter. URLs can be exposed through browser history, logs and shared messages. | Replaced URL-based authentication with an authorization header and constant-time token comparison. | `test_F4_key_in_url_rejected` |
| F5 | Missing Abuse Protection | High | The original enquiry route had no IP-based rate limit or per-phone notification cap. | Added IP-based rate limiting and a per-phone SMS cap. | `test_F5_ip_rate_limit`, `test_F5_sms_cap_per_phone` |
| F6 | Insufficient Input Validation | Medium | The original route accepted submitted values without appropriate validation. | Added validation for name, phone number and course fields. | `test_F6_bad_phone_rejected` |
| F7 | Personal Information in Logs | Medium | The original application logged the student's name, phone number and course. | Changed logging to use the enquiry ID rather than directly logging personal information. | `test_F7_no_pii_in_logs` |
| F8 | Missing Privacy Notice and Contact Permission | Medium | The original form did not display a privacy notice or require an explicit contact-permission checkbox. | Added a privacy notice and a required contact-permission field. | `test_F8_consent_required` |
| F9 | Missing Data Retention Mechanism | Medium | The original application did not include a mechanism to remove old enquiry records. | Added configurable retention and a `purge_old()` cleanup function. | `test_F9_retention_purge` |

## 3. Testing and Verification

The patched application was tested using automated Python unittest regression tests.

Command used:

```bash
python -m unittest discover -s tests -v
```

**Result:** All 12 regression tests passed.

The tests cover:

- SQL injection in enquiry submission and admin search.
- Hardcoded secret detection.
- Template injection and stored XSS.
- Admin authentication.
- IP-based rate limiting.
- Per-phone notification limits.
- Invalid phone number rejection.
- Personal information in logs.
- Contact permission enforcement.
- Data retention cleanup.

All tests use fictional information and local test data. No real SMS messages or external network requests are involved.

## 4. DPDP Act 2023 – Privacy Compliance Review

The Digital Personal Data Protection Act, 2023, is relevant because the application collects personal data such as names and phone numbers.

The following provisions should be considered:

### Section 5 – Notice

The Data Fiduciary must provide notice containing information about the personal data and the purpose of processing, in accordance with the Act.

**Audit observation:** The original application did not display a privacy notice.

**Recommendation:** Explain the collection of names and phone numbers, the callback purpose, contact details for questions and how individuals can exercise their rights.

### Section 6 – Consent

Consent must meet the requirements of the Act, including being free, specific, informed, unconditional and unambiguous, with a clear affirmative action.

**Audit observation:** The original application did not ask for explicit contact permission.

**Recommendation:** Provide a clear, separate checkbox explaining that the information will be used to contact the student about the selected course. The patched application requires contact permission.

### Section 7(a) – Certain Legitimate Uses

This provision addresses processing for the specified purpose where the Data Principal voluntarily provided personal data and has not indicated that they do not consent to its use.

**Audit observation:** The original application did not provide a clear permission mechanism.

**Recommendation:** Document the purpose of collection and ensure the processing follows the applicable requirements of the Act.

### Section 8(7) – Erasure

The Data Fiduciary must erase personal data when the Data Principal withdraws consent or when it is reasonable to assume that the specified purpose is no longer being served, unless retention is necessary for compliance with law.

**Audit observation:** The original application had no retention or deletion mechanism.

**Recommendation:** Configure a suitable retention period and implement deletion procedures, including a process for handling applicable deletion requests.

### Section 8(5) – Security Safeguards

The Data Fiduciary must protect personal data through reasonable security safeguards to prevent personal data breaches.

**Audit observation:** The original application contained SQL injection, insecure authentication, exposed secrets and unsafe rendering.

**Recommendation:** Use parameterized queries, secure authentication, environment-based secrets, output escaping and appropriate access controls.

**Important legal note:** This review identifies relevant provisions and technical gaps. It does not certify full DPDP Act compliance. Applicability and implementation obligations should be checked against the Act, applicable rules and commencement notifications.

## 5. Limitations

- The audit was performed against the supplied fictional application.
- Testing was conducted locally with fictional data.
- The SMS integration is a stub. Actual SMS delivery, provider security and billing were not tested.
- The patched application's in-memory rate limiter is suitable for demonstration, not a multi-worker production deployment.
- Production deployment requires additional security review, HTTPS, secure secret management, a shared rate limiter and scheduled retention cleanup.

## 6. Conclusion

The audit identified nine security and privacy issues in the original Flask enquiry application.

The patched application introduces security controls and automated regression tests to address these issues. All 12 regression tests passed during local verification.

The application is suitable as a security-remediation demonstration, but additional production testing and privacy review are required before real student information is collected.