# ltsboot changes

## 5.7.14.1 (unreleased)

All files changed relative to the base tag are listed here.

| File | Change | CVE/Issue |
|---|---|---|
| crypto/src/main/java/org/springframework/security/crypto/bcrypt/BCrypt.java | Reject passwords longer than 72 bytes when hashing new passwords (not when checking) | CVE-2025-22228 |
| crypto/src/test/java/org/springframework/security/crypto/bcrypt/BCryptPasswordEncoderTests.java | Regression tests for BCrypt max password length | CVE-2025-22228 |

Behaviour changes (CVE-2025-22228): `BCryptPasswordEncoder.encode()` and `BCrypt.hashpw()` now throw `IllegalArgumentException` for passwords over 72 bytes. `matches()`/`checkpw()` on existing hashes still truncate and match (backwards compatibility, as upstream).

Applications should validate password length (at most 72 bytes in UTF-8) before calling `PasswordEncoder#encode` and show a validation error instead of letting the `IllegalArgumentException` surface as an HTTP 500 (e.g. 25+ CJK characters already exceed 72 bytes).
| web/src/main/java/org/springframework/security/web/util/OnCommittedResponseWrapper.java | Override setHeader/setIntHeader/addIntHeader to track Content-Length | CVE-2026-22732 |
| web/src/test/java/org/springframework/security/web/util/OnCommittedResponseWrapperTests.java | Regression tests for Content-Length via setHeader/setIntHeader/addIntHeader | CVE-2026-22732 |
