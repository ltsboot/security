# ltsboot changes

## 5.7.14.1 (unreleased)

All files changed relative to the base tag are listed here.

### Changed files

| File | Change | CVE/Issue |
|---|---|---|
| crypto/src/main/java/org/springframework/security/crypto/bcrypt/BCrypt.java | Reject passwords longer than 72 bytes when hashing new passwords (not when checking) | CVE-2025-22228 |
| crypto/src/test/java/org/springframework/security/crypto/bcrypt/BCryptPasswordEncoderTests.java | Regression tests for BCrypt max password length | CVE-2025-22228 |
| web/src/main/java/org/springframework/security/web/util/OnCommittedResponseWrapper.java | Override setHeader/setIntHeader/addIntHeader to track Content-Length | CVE-2026-22732 |
| web/src/test/java/org/springframework/security/web/util/OnCommittedResponseWrapperTests.java | Regression tests for Content-Length via setHeader/setIntHeader/addIntHeader | CVE-2026-22732 |
| core/src/main/java/org/springframework/security/authentication/dao/AbstractUserDetailsAuthenticationProvider.java | Run `additionalAuthenticationChecks` (password matching) even when pre-authentication checks fail; new `setAlwaysPerformAdditionalChecksOnUser` (default `true`) | CVE-2026-22746 |
| core/src/test/java/org/springframework/security/authentication/dao/DaoAuthenticationProviderTests.java | Regression tests for the above | CVE-2026-22746 |
| web/src/main/java/org/springframework/security/web/savedrequest/CookieRequestCache.java | Store only the relative URI in the REDIRECT_URI cookie; ignore cookie values that are not relative paths; take scheme/host/port from the current request; UTF-8 encoding | CVE-2026-41706 |
| web/src/main/java/org/springframework/security/web/server/savedrequest/CookieServerRequestCache.java | Ignore cookie values that are not relative paths; UTF-8 encoding | CVE-2026-41706 |
| web/src/main/java/org/springframework/security/web/authentication/preauth/x509/SubjectX500PrincipalExtractor.java | New public API (`@since 5.7.14.1`): RDN-based (`X500Principal`/`LdapName`) principal extractor, most-specific CN or emailAddress | CVE-2026-47838 |
| web/src/main/java/org/springframework/security/web/authentication/preauth/x509/SubjectDnX509PrincipalExtractor.java | `@Deprecated` in favour of `SubjectX500PrincipalExtractor` (as upstream 6.5.11) | CVE-2026-47838 |
| web/src/test/java/org/springframework/security/web/authentication/preauth/x509/SubjectX500PrincipalExtractorTests.java | New regression tests | CVE-2026-47838 |
| web/src/test/java/org/springframework/security/web/authentication/preauth/x509/SubjectDnX509PrincipalExtractorTests.java, web/src/test/java/org/springframework/security/web/authentication/preauth/x509/X509TestUtils.java | Crafted-DN and multi-CN test certificates | CVE-2026-47838 |
| config/.../web/server/ServerHttpSecurity.java | Reactive `x509()` default principal extractor switched to `SubjectX500PrincipalExtractor` (as upstream 6.5.x e3ad551ab3); javadoc updated | CVE-2026-47838 |
| config/.../web/server/ServerHttpSecurityTests.java | Regression test: reactive default resolves the correct CN for a crafted DN | CVE-2026-47838 |
| etc/checkstyle/header.txt | Build config: the original-authors copyright alternative also accepts `20\d\d-present` so the upstream header `2004-present` of the new class can be kept verbatim | CVE-2026-47838 |
| web/src/main/java/org/springframework/security/web/savedrequest/CookieRequestCache.java | Ignore a REDIRECT_URI cookie that is not valid Base64 (return no saved request instead of throwing IllegalArgumentException) | HARDEN-3 |
| saml2/saml2-service-provider/src/opensaml3Main/.../OpenSamlAuthenticationProvider.java, saml2/saml2-service-provider/src/opensaml4Main/.../OpenSaml4AuthenticationProvider.java | `process()`: stop (throw the first error) when the response signature validation fails, and skip decryption/validation of an assertion whose signature validation failed, so nothing is decrypted before its signature is verified (ordering semantics of upstream 6.5.x e50c2a6a74; 5.7 has no `BaseOpenSamlAuthenticationProvider`) | CVE-2026-41694 |
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/authentication/logout/OpenSamlLogoutRequestValidator.java, OpenSamlLogoutResponseValidator.java | `validate()`: verify the signature first and return only the signature errors if any, without decrypting the `EncryptedID` or validating issuer/destination/subject/status (as upstream cf06871200) | CVE-2026-41694 |
| saml2/saml2-service-provider/src/{opensaml3Test,opensaml4Test,test}/.../OpenSaml(4)AuthenticationProviderTests.java, authentication/logout/OpenSamlLogout{Request,Response}ValidatorTests.java | Regression tests (no decryption/validation after an invalid signature); `authenticateWhenDecryptionKeysAreWrongThenThrowAuthenticationException` now uses a verifying registration | CVE-2026-41694 |

### Behaviour changes

- **CVE-2025-22228**: `BCryptPasswordEncoder.encode()` and `BCrypt.hashpw()` now throw `IllegalArgumentException` for passwords over 72 bytes. `matches()`/`checkpw()` on existing hashes still truncate and match (backwards compatibility, as upstream).

  Applications should validate password length (at most 72 bytes in UTF-8) before calling `PasswordEncoder#encode` and show a validation error instead of letting the `IllegalArgumentException` surface as an HTTP 500 (e.g. 25+ CJK characters already exceed 72 bytes).

- **CVE-2026-22746**: for disabled, locked or expired users, `AbstractUserDetailsAuthenticationProvider` now also invokes
  `additionalAuthenticationChecks` (for `DaoAuthenticationProvider`: password hashing) before throwing. The exception
  thrown is unchanged (the pre-authentication failure such as `DisabledException`/`LockedException`; an
  `AuthenticationException` from the additional checks is swallowed). Subclasses whose additional checks have side
  effects now see them for such users; call `setAlwaysPerformAdditionalChecksOnUser(false)` to restore the old behaviour.

- **CVE-2026-41706**: REDIRECT_URI cookies holding an absolute or protocol-relative URL (e.g. issued by an earlier version) are ignored, so the user lands on the default target once. New cookies hold only path and query.

- **HARDEN-3**: a forged/malformed non-Base64 REDIRECT_URI cookie no longer causes HTTP 500; it is ignored. Merge after CVE-2026-41706 (same file, branch based on it).

- **CVE-2026-41694**: SAML login (`OpenSamlAuthenticationProvider`, `OpenSaml4AuthenticationProvider`) and logout request/response validation now verify signatures before any decryption: a response whose signature fails is rejected immediately with its signature error (the `responseValidator`/`assertionValidator` and decrypters are not invoked), an assertion with an invalid signature is neither decrypted nor validated, and logout validators return only the signature errors (INVALID_SIGNATURE) instead of additionally reporting issuer/destination/subject errors or decryption failures. Custom decrypters therefore no longer run for unverified content.

### Security notices

#### Security notice — CVE-2026-47838 (mitigated, not closed by default for servlet)

New public API `SubjectX500PrincipalExtractor` (`@since 5.7.14.1`), RDN-based and not regex-based; `SubjectDnX509PrincipalExtractor` is deprecated.

- Servlet: the default is unchanged (as in upstream 6.5.x). Applications using client-certificate authentication MUST call
  `http.x509().x509PrincipalExtractor(new SubjectX500PrincipalExtractor())`.
- `X509Configurer#subjectPrincipalRegex(...)` and the XML `subject-principal-regex` attribute still use the regex-based extractor and remain vulnerable.
- XML namespace users (5.7 has no `principal-extractor-ref`) must declare their own `X509AuthenticationFilter` bean with `principalExtractor` set to
  `SubjectX500PrincipalExtractor`.
- Behaviour change (reactive): `ServerHttpSecurity.x509()` now defaults to `SubjectX500PrincipalExtractor`; principal names may differ
  for unusual DNs (e.g. a CN embedded in another RDN value, multiple CNs: the most specific, left-most CN is returned).
