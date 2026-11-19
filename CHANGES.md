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
| core/src/main/java/org/springframework/security/authentication/dao/AbstractUserDetailsAuthenticationProvider.java | Run `additionalAuthenticationChecks` (password matching) even when pre-authentication checks fail; new `setAlwaysPerformAdditionalChecksOnUser` (default `true`) | CVE-2026-22746 |
| core/src/test/java/org/springframework/security/authentication/dao/DaoAuthenticationProviderTests.java | Regression tests for the above | CVE-2026-22746 |

### Behaviour changes

- CVE-2026-22746: for disabled, locked or expired users, `AbstractUserDetailsAuthenticationProvider` now also invokes
  `additionalAuthenticationChecks` (for `DaoAuthenticationProvider`: password hashing) before throwing. The exception
  thrown is unchanged (the pre-authentication failure such as `DisabledException`/`LockedException`; an
  `AuthenticationException` from the additional checks is swallowed). Subclasses whose additional checks have side
  effects now see them for such users; call `setAlwaysPerformAdditionalChecksOnUser(false)` to restore the old behaviour.
| web/src/main/java/org/springframework/security/web/savedrequest/CookieRequestCache.java | Store only the relative URI in the REDIRECT_URI cookie; ignore cookie values that are not relative paths; take scheme/host/port from the current request; UTF-8 encoding | CVE-2026-41706 |
| web/src/main/java/org/springframework/security/web/server/savedrequest/CookieServerRequestCache.java | Ignore cookie values that are not relative paths; UTF-8 encoding | CVE-2026-41706 |

Behaviour changes (CVE-2026-41706): REDIRECT_URI cookies holding an absolute or protocol-relative URL (e.g. issued by an earlier version) are ignored, so the user lands on the default target once. New cookies hold only path and query.

| web/src/main/java/org/springframework/security/web/savedrequest/CookieRequestCache.java | Ignore a REDIRECT_URI cookie that is not valid Base64 (return no saved request instead of throwing IllegalArgumentException) | HARDEN-3 |

Behaviour changes (HARDEN-3): a forged/malformed non-Base64 REDIRECT_URI cookie no longer causes HTTP 500; it is ignored. Merge after CVE-2026-41706 (same file, branch based on it).
