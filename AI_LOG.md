# AI-use and fact-check log

**Tools:** (1) the ChatGPT security review (claims S1-S6, from the case pack); (2) Claude, which drafted the patched `app.py` and `tests/test_security.py` and located the legal sources. All testing was on my own local copy, using fictional data and a stubbed `send_sms`. Nothing was sent to any live site.

## A. The ChatGPT review (S1-S6)

| ID | AI claim | Verdict | How checked / evidence | Change |
|---|---|---|---|---|
| S1 | f-strings escape quotes in sqlite3 | **Wrong** | Name `a','1','c'),('INJECTED','2','3'),('z` stored 3 rows from one POST; `q=zzz' OR 1=1 --` returned every row (`test_F1_*`). Python's sqlite3 docs say to use `?` placeholders. | Parameterised both queries. |
| S2 | Move secrets to env vars | **Right, incomplete** | Source holds the SMS key, `secret_key` and `admin123` (`test_F2`). They are already exposed (repo and WhatsApp link). | Env vars, no defaults; rotate the key and admin link. |
| S3 | MD5-hash phone numbers "to comply with privacy law" | **Wrong** | The Act has no hashing requirement (see C). A 10-digit number is easy to brute-force, and the SMS needs the real number. | Not adopted. |
| S4 | DPDP requires AES-256 for all personal data | **Wrong** | s.8(5) says "reasonable security safeguards". Rule 6 lists, as a minimum, measures "such as" encryption, obfuscation, masking or virtual tokens. No cipher is named. | No such claim made. |
| S5 | Rate-limit /enquire | **Right, incomplete** | 10 POSTs gave no 429; 6 POSTs for one phone (different IPs) sent 6 SMS (`test_F5_*`). Each POST triggers a paid SMS to any number. | Per-IP limit (5/min) plus per-phone cap (2/day). |
| S6 | No XSS because Flask autoescapes | **Wrong** | Autoescape only covers variables passed into a template. The app builds the template from user data, so `{{7*7}}` was evaluated and `{{config['SECRET_KEY']}}` leaked the key; `<script>` was unescaped (`test_F3_*`). | Data passed as template variables. |

## B. Serious issues the AI missed

1. **Server-side template injection / stored XSS (F3), critical.** The AI said "no risk".
2. **Admin key in URL (F4), high:** hard-coded, shared in WhatsApp, non-constant-time check. Now a bearer header with `hmac.compare_digest`.
3. **SMS cost abuse (F5), high:** the AI missed the per-phone cap.
4. **PII in logs (F7), no validation (F6), no consent (F8), no retention (F9), medium.**

## C. DPDP Act, 2023 (official text, indiacode.nic.in, as on 19 Nov 2025)

- **s.8(5):** a Data Fiduciary "shall protect personal data in its possession or under its control ... by taking reasonable security safeguards to prevent personal data breach". Relevant to F1-F4 and F7.
- **s.8(7)(a):** unless retention is necessary for compliance with law, erase personal data "upon the Data Principal withdrawing her consent or as soon as it is reasonable to assume that the specified purpose is no longer being served, whichever is earlier". Relevant to F9. s.8(8) deems the purpose no longer served after a prescribed period of no contact.
- **ss.5-6:** a consent request must be accompanied or preceded by a notice of the data, the purpose, how to exercise rights and how to complain to the Board (s.5(1)). Consent must be "free, specific, informed, unconditional and unambiguous with a clear affirmative action" (s.6(1)); the fiduciary must prove notice and consent were given (s.6(10)). Relevant to F8.
- **Limit on this claim:** s.7(a) permits processing for the specified purpose for which a person "voluntarily provided" their data, so a callback may not need s.6 consent. The consent checkbox is good practice, not a proven legal requirement.
- **Rule 6** (DPDP Rules, 2025, G.S.R. 846(E)): the minimum safeguards include "appropriate data security measures, such as ... encryption, obfuscation, masking or the use of virtual tokens". I read the Rules only via a public copy, not the Gazette.
- **Timing:** the Act's commencement footnote puts ss.3-5, most of s.6, and ss.7-17 18 months after 13 Nov 2025 (about May 2027), so they are not yet in force. s.8(5) breach carries a penalty of up to Rs 250 crore (Schedule).

## D. AI-generated code and test results

Claude drafted the fix and 12 tests; I read every line. A first `test_F1_sqli_search` passed on the vulnerable code (the trailing `%'` neutralised the payload), so I changed it to `zzz' OR 1=1 --`.

- **Original:** `Ran 12 tests ... FAILED (failures=11, errors=1)` (F9 errors because `purge_old` does not exist).
- **Fixed:** `Ran 12 tests ... OK`, all 12 tests `ok`.

## E. Accuracy summary

Right but incomplete: S2, S5. Wrong: S1, S3, S4, S6. Missed: F3, F4, SMS cost abuse.
