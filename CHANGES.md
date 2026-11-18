# ltsboot changes

## 5.7.14.1 (unreleased)

All files changed relative to the base tag are listed here.

| File | Change | CVE/Issue |
|---|---|---|
| web/src/main/java/org/springframework/security/web/authentication/preauth/x509/SubjectX500PrincipalExtractor.java | New public API (`@since 5.7.14.1`): RDN-based (`X500Principal`/`LdapName`) principal extractor, most-specific CN or emailAddress | CVE-2026-47838 |
| web/src/main/java/org/springframework/security/web/authentication/preauth/x509/SubjectDnX509PrincipalExtractor.java | `@Deprecated` in favour of `SubjectX500PrincipalExtractor` (as upstream 6.5.11) | CVE-2026-47838 |
| web/src/test/java/org/springframework/security/web/authentication/preauth/x509/SubjectX500PrincipalExtractorTests.java | New regression tests | CVE-2026-47838 |
| web/src/test/java/org/springframework/security/web/authentication/preauth/x509/SubjectDnX509PrincipalExtractorTests.java, web/src/test/java/org/springframework/security/web/authentication/preauth/x509/X509TestUtils.java | Crafted-DN and multi-CN test certificates | CVE-2026-47838 |
| config/.../web/server/ServerHttpSecurity.java | Reactive `x509()` default principal extractor switched to `SubjectX500PrincipalExtractor` (as upstream 6.5.x e3ad551ab3); javadoc updated | CVE-2026-47838 |
| config/.../web/server/ServerHttpSecurityTests.java | Regression test: reactive default resolves the correct CN for a crafted DN | CVE-2026-47838 |
| etc/checkstyle/header.txt | Build config: the original-authors copyright alternative also accepts `20\d\d-present` so the upstream header `2004-present` of the new class can be kept verbatim | CVE-2026-47838 |

### Security notice — CVE-2026-47838 (mitigated, not closed by default for servlet)

New public API `SubjectX500PrincipalExtractor` (`@since 5.7.14.1`), RDN-based and not regex-based; `SubjectDnX509PrincipalExtractor` is deprecated.

- Servlet: the default is unchanged (as in upstream 6.5.x). Applications using client-certificate authentication MUST call
  `http.x509().x509PrincipalExtractor(new SubjectX500PrincipalExtractor())`.
- `X509Configurer#subjectPrincipalRegex(...)` and the XML `subject-principal-regex` attribute still use the regex-based extractor and remain vulnerable.
- XML namespace users (5.7 has no `principal-extractor-ref`) must declare their own `X509AuthenticationFilter` bean with `principalExtractor` set to
  `SubjectX500PrincipalExtractor`.
- Behaviour change (reactive): `ServerHttpSecurity.x509()` now defaults to `SubjectX500PrincipalExtractor`; principal names may differ
  for unusual DNs (e.g. a CN embedded in another RDN value, multiple CNs: the most specific, left-most CN is returned).
