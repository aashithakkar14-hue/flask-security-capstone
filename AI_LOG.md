# AI-Use and Fact-Check Log

## Tools Used

1. **ChatGPT:** Provided the initial security review claims S1–S6 from the assignment case pack.
2. **Claude:** Assisted in drafting the patched `app.py` and `tests/test_security.py`, and identifying relevant DPDP Act and Rules sources.

I reviewed the generated code and test cases. All testing was conducted on my local application using fictional data. The `send_sms` function was replaced with a test stub, so no real SMS messages were sent and no live website was tested.

## A. Verification of the Initial ChatGPT Review (S1–S6)

| ID | AI claim | Verdict | Verification and evidence | Action taken |
|---|---|---|---|---|
| S1 | Python f-strings escape quotes in SQLite queries. | **Wrong** | The original SQL statements directly inserted user-controlled values into SQL strings. I used SQL injection test payloads to examine the insert and search operations. Python's SQLite documentation recommends parameter substitution using placeholders. | Replaced dynamic SQL with parameterized queries using `?` placeholders. |
| S2 | Move secrets to environment variables. | **Right, incomplete** | The original source contained a Flask secret key, an SMS API key and a hardcoded admin password. | Moved configuration to environment variables and removed hardcoded production-secret defaults. Recommended rotating any real credentials that may have been exposed. |
| S3 | MD5-hash phone numbers to comply with privacy law. | **Wrong** | I found no general requirement in the DPDP Act to MD5-hash all phone numbers. MD5 is also unsuitable as a security measure for protecting low-entropy phone numbers. The application needs the actual number to arrange a callback. | Did not adopt MD5 hashing. Recommended appropriate access controls and protection of personal information. |
| S4 | DPDP requires AES-256 encryption for all personal data. | **Wrong** | Section 8(5) of the Act refers to reasonable security safeguards. Rule 6 of the DPDP Rules, 2025 describes appropriate measures such as encryption, obfuscation, masking and virtual tokens; it does not prescribe AES-256 as the universal cipher. | Did not claim that AES-256 is a universal statutory requirement. |
| S5 | Add rate limiting to `/enquire`. | **Right, incomplete** | The original route had no application-level rate limiting or per-phone notification cap. I tested repeated submissions locally. The SMS function was stubbed, so actual SMS delivery and charges were not tested. | Added an IP-based limit of five submissions per minute and a per-phone cap of two notifications per day. |
| S6 | Flask autoescaping means there is no XSS risk. | **Wrong** | The original application constructed an HTML template string using database values and passed it to `render_template_string()`. This allowed template expressions to be evaluated and unsafe HTML to be rendered. | Replaced dynamic template construction with a fixed template and passed database values as variables so that Jinja can escape them. |

## B. Additional Issues Identified Beyond the Initial AI Review

The initial review did not adequately identify the following issues:

1. **Server-Side Template Injection (SSTI) and Stored XSS – Critical:** User-controlled content was included in the template source. I used template-expression and HTML-script payloads to verify the issue.
2. **Admin authentication through a URL parameter – High:** The original application accepted a hardcoded admin key through a URL query parameter. The patched version uses an authorization header and `hmac.compare_digest`.
3. **SMS abuse protection – High:** The original route had no per-phone notification cap. The patched version adds IP and per-phone limits. Actual provider billing was not tested.
4. **Personal information in logs – Medium:** The original application logged names and phone numbers. The patched version logs the enquiry ID instead.
5. **Insufficient input validation – Medium:** The patched version validates submitted fields, including phone numbers.
6. **Missing contact permission and privacy notice – Medium:** The original form did not request explicit contact permission or display a privacy notice.
7. **Missing retention mechanism – Medium:** The original application did not provide a scheduled data-cleanup mechanism. The patched version adds `purge_old()`.

## C. DPDP Act, 2023 and Rules – Legal Fact-Checking

I consulted the Digital Personal Data Protection Act, 2023, and the Digital Personal Data Protection Rules, 2025.

### Section 5 – Notice

The Act describes information that must be provided in a notice, including the personal data being processed and the purpose of processing.

**Application relevance:** The original form did not provide a privacy notice. The patched form includes a notice explaining the collection and use of enquiry information.

### Section 6 – Consent

Section 6(1) describes consent as free, specific, informed, unconditional and unambiguous, with a clear affirmative action.

**Application relevance:** The patched form includes a contact-permission checkbox. However, a checkbox alone does not establish complete legal compliance.

### Section 7(a) – Certain Legitimate Uses

Section 7(a) addresses processing for a specified purpose where an individual voluntarily provided personal data and has not indicated that they do not consent to its use.

**Application relevance:** A callback request may potentially fall within this provision. Therefore, I have not claimed that a separate consent checkbox is necessarily required for every callback. The notice and permission mechanism are included as privacy-conscious design measures.

### Section 8(5) – Security Safeguards

The provision requires a Data Fiduciary to protect personal data through reasonable security safeguards to prevent personal data breaches.

**Application relevance:** SQL injection, insecure authentication, unsafe rendering and personal information in logs are relevant security concerns.

### Section 8(7) – Erasure

The provision addresses erasure when consent is withdrawn or when it is reasonable to assume that the specified purpose is no longer being served, subject to legal retention requirements.

**Application relevance:** The patched application includes a configurable retention period and a cleanup function. This is a technical mechanism, not proof of complete legal compliance.

### Rule 6 – Reasonable Security Safeguards

Rule 6 of the DPDP Rules, 2025 describes appropriate safeguards, including measures such as encryption, obfuscation, masking and virtual tokens.

I did not interpret this as a requirement to use AES-256 in every application.

### Commencement and Timing

The commencement notification G.S.R. 843(E), dated 13 November 2025, provides for staggered commencement.

- Certain institutional and administrative provisions commenced on 13 November 2025.
- Section 6(9) and Section 27(1)(d) were scheduled to commence one year after publication.
- Sections 3–5, Sections 6(1)–6(8) and 6(10), Sections 7–17 and other listed provisions were scheduled to commence eighteen months after publication, approximately 13 May 2027.

Rule 6 of the DPDP Rules, 2025 is also scheduled to commence eighteen months after publication, approximately 13 May 2027.

Therefore, as of 9 December 2026, the main notice, consent and security-safeguard provisions discussed above have not yet reached their scheduled commencement date. This is a review of the published legal framework and not a legal compliance certification.

**Primary legal sources:**

- Digital Personal Data Protection Act, 2023 – India Code: https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf
- Commencement notification G.S.R. 843(E): https://egazette.gov.in/WriteReadData/2025/267647.pdf
- Digital Personal Data Protection Rules, 2025, G.S.R. 846(E): https://egazette.gov.in/WriteReadData/2025/267650.pdf

## D. AI-Generated Code and Testing

Claude assisted in drafting the patched application and the 12 regression tests. I reviewed the generated code and adjusted the tests where necessary.

During testing, I found that an initial SQL injection search payload did not reliably demonstrate the vulnerability because the trailing SQL wildcard and quote affected the query. I changed the test payload to:

```sql
zzz' OR 1=1 --
```

This made the intended SQL injection test clearer.

The original application and patched application were examined locally. The original application's test run was not a clean automated comparison because the original and patched applications use different database schemas and configuration. Therefore, original-app test failures are not treated as proof that every vulnerability was independently reproduced by the automated suite.

**Final patched application test command:**

```bash
python -m unittest discover -s tests -v
```

**Final patched application result:**

```text
Ran 12 tests
OK
```

All 12 regression tests passed in the final local test run.

## E. Accuracy Summary

| Classification | AI claims |
|---|---|
| Right but incomplete | S2 – Secrets in environment variables; S5 – Rate limiting |
| Wrong | S1 – SQL quote escaping; S3 – MD5 requirement; S4 – AES-256 requirement; S6 – No XSS risk |
| Additional issues identified | SSTI, stored XSS, URL-based admin authentication, SMS abuse protection, PII logging, input validation, contact permission and data retention |

## F. Conclusion

AI tools helped accelerate the security review and development process, but their output was not accepted without verification.

I reviewed the original source, examined the suggested fixes, adjusted test payloads and ran the final regression suite locally.

The final patched application passed all 12 regression tests. This project demonstrates the importance of independently checking AI-generated security advice, testing fixes and verifying legal claims against primary sources.