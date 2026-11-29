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
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/authentication/Saml2Utils.java, authentication/logout/Saml2Utils.java, web/authentication/Saml2Utils.java, web/authentication/logout/Saml2Utils.java | `samlInflate` now writes through a new package-private `CappedOutputStream` that fails once the inflated payload exceeds 1 MiB (as upstream 6.5.x 9d4d9065b4) | CVE-2026-40988 |
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/web/Saml2AuthenticationTokenConverter.java | Same 1 MiB cap on the inline inflate of the REDIRECT-binding `SAMLResponse` (private nested `CappedOutputStream`; upstream 6.5.x has no such converter copy) | CVE-2026-40988 |
| saml2/saml2-service-provider/src/test/java/org/springframework/security/saml2/provider/service/web/Saml2AuthenticationTokenConverterTests.java, authentication/Saml2AuthenticationRequestFactoryTests.java, authentication/logout/OpenSamlLogout{Request,Response}ValidatorTests.java, web/authentication/logout/OpenSamlLogoutResponseResolverTests.java, web/authentication/Saml2UtilsTests.java (new) | Regression tests: a deflated payload above 1 MiB is rejected at each REDIRECT-binding inflate site | CVE-2026-40988 |
| web/src/main/java/org/springframework/security/web/server/savedrequest/CookieServerRequestCache.java | Ignore cookie values that are not relative paths; UTF-8 encoding | CVE-2026-41706 |
| web/src/main/java/org/springframework/security/web/authentication/preauth/x509/SubjectX500PrincipalExtractor.java | New public API (`@since 5.7.14.1`): RDN-based (`X500Principal`/`LdapName`) principal extractor, most-specific CN or emailAddress | CVE-2026-47838 |
| web/src/main/java/org/springframework/security/web/authentication/preauth/x509/SubjectDnX509PrincipalExtractor.java | `@Deprecated` in favour of `SubjectX500PrincipalExtractor` (as upstream 6.5.11) | CVE-2026-47838 |
| web/src/test/java/org/springframework/security/web/authentication/preauth/x509/SubjectX500PrincipalExtractorTests.java | New regression tests | CVE-2026-47838 |
| web/src/test/java/org/springframework/security/web/authentication/preauth/x509/SubjectDnX509PrincipalExtractorTests.java, web/src/test/java/org/springframework/security/web/authentication/preauth/x509/X509TestUtils.java | Crafted-DN and multi-CN test certificates | CVE-2026-47838 |
| config/.../web/server/ServerHttpSecurity.java | Reactive `x509()` default principal extractor switched to `SubjectX500PrincipalExtractor` (as upstream 6.5.x e3ad551ab3); javadoc updated | CVE-2026-47838 |
| config/.../web/server/ServerHttpSecurityTests.java | Regression test: reactive default resolves the correct CN for a crafted DN | CVE-2026-47838 |
| etc/checkstyle/header.txt | Build config: the original-authors copyright alternative also accepts `20\d\d-present` so the upstream header `2004-present` of the new class can be kept verbatim | CVE-2026-47838 |
| web/src/main/java/org/springframework/security/web/savedrequest/CookieRequestCache.java | Ignore a REDIRECT_URI cookie that is not valid Base64 (return no saved request instead of throwing IllegalArgumentException) | HARDEN-3 |
| ldap/.../server/UnboundIdContainer.java | Embedded UnboundID listener bound to the loopback address instead of all interfaces | CVE-2026-59270 |
| ldap/src/integration-test/.../UnboundIdContainerTests.java | Regression test: listener address is a loopback address | CVE-2026-59270 |
| config/.../ldap/LdapServerBeanDefinitionParser.java, EmbeddedLdapServerContextSourceFactoryBean.java, annotation/.../LdapAuthenticationProviderConfigurer.java | Default-port probe `ServerSocket` bound to loopback (consistent with the container) | CVE-2026-59270 |
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/servlet/filter/Saml2WebSsoAuthenticationRequestFilter.java | HTML-escape the form action (asserting-party SSO location) in the auto-submitting POST binding page | CVE-2026-41003 |
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/web/authentication/logout/Saml2LogoutRequestFilter.java | HTML-escape the form action (SLO response location) in the POST binding page | CVE-2026-41003 |
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/web/authentication/logout/Saml2RelyingPartyInitiatedLogoutSuccessHandler.java | HTML-escape the form action (SLO location) in the POST binding page | CVE-2026-41003 |
| saml2/saml2-service-provider/src/test/java/org/springframework/security/saml2/provider/service/servlet/filter/Saml2WebSsoAuthenticationRequestFilterTests.java, saml2/saml2-service-provider/src/test/java/org/springframework/security/saml2/provider/service/web/authentication/logout/Saml2LogoutRequestFilterTests.java, saml2/saml2-service-provider/src/test/java/org/springframework/security/saml2/provider/service/web/authentication/logout/Saml2RelyingPartyInitiatedLogoutSuccessHandlerTests.java | Regression tests: a malicious action URL is escaped in the generated HTML | CVE-2026-41003 |
| web/src/main/java/org/springframework/security/web/authentication/www/DigestAuthenticationFilter.java | Compare the digest response and the nonce signature in constant time (private `isEqual` helper over `MessageDigest.isEqual`); no new public API (upstream 475af0d3db adds public `Utf8#isEqual` instead) | CVE-2026-59276 |
| core/src/main/java/org/springframework/security/core/token/KeyBasedPersistenceTokenService.java | Compare the key signature in constant time (private `isEqual` helper; upstream bbc6273abf) | CVE-2026-59276 |
| web/src/test/java/org/springframework/security/web/authentication/www/DigestAuthenticationFilterTests.java, core/src/test/java/org/springframework/security/core/token/KeyBasedPersistenceTokenServiceTests.java | Bytecode-level regression guards that the comparisons use `MessageDigest.isEqual` | CVE-2026-59276 |
| saml2/saml2-service-provider/src/opensaml3Main/.../OpenSamlAuthenticationProvider.java, saml2/saml2-service-provider/src/opensaml4Main/.../OpenSaml4AuthenticationProvider.java | `process()`: stop (throw the first error) when the response signature validation fails, and skip decryption/validation of an assertion whose signature validation failed, so nothing is decrypted before its signature is verified (ordering semantics of upstream 6.5.x e50c2a6a74; 5.7 has no `BaseOpenSamlAuthenticationProvider`) | CVE-2026-41694 |
| saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/authentication/logout/OpenSamlLogoutRequestValidator.java, OpenSamlLogoutResponseValidator.java | `validate()`: verify the signature first and return only the signature errors if any, without decrypting the `EncryptedID` or validating issuer/destination/subject/status (as upstream cf06871200) | CVE-2026-41694 |
| saml2/saml2-service-provider/src/{opensaml3Test,opensaml4Test,test}/.../OpenSaml(4)AuthenticationProviderTests.java, authentication/logout/OpenSamlLogout{Request,Response}ValidatorTests.java | Regression tests (no decryption/validation after an invalid signature); `authenticateWhenDecryptionKeysAreWrongThenThrowAuthenticationException` now uses a verifying registration | CVE-2026-41694 |
| rsocket/src/main/java/org/springframework/security/rsocket/metadata/BasicAuthenticationDecoder.java | Validate 4-byte username length (`remaining >= 4`, `0 <= usernameSize <= remaining`) before allocating `new byte[usernameSize]` in both `decode` and `decodeToMono`, failing with `DecodingException`; decode UTF-8 consistently with `BasicAuthenticationEncoder`; release `DataBuffer` in `finally` / `doOnDiscard` and join multi-buffer `Flux<DataBuffer>` in `decodeToMono` with a 256 KiB cap; no public API change | CVE-2026-59331 |
| rsocket/src/test/java/org/springframework/security/rsocket/metadata/BasicAuthenticationDecoderTests.java, rsocket/src/test/java/org/springframework/security/rsocket/authentication/BasicAuthenticationPayloadExchangeConverterTests.java (new) | Regression tests for oversized (`Integer.MAX_VALUE` and `> remaining`), negative, and truncated (`< 4` bytes) basic auth payloads, pooled `ByteBuf` refCnt release on valid/error paths, fragmented `Flux<DataBuffer>` joining & size cap, and valid round-trips | CVE-2026-59331 |

### Behaviour changes

- **CVE-2026-59331**: `BasicAuthenticationDecoder` (and `BasicAuthenticationPayloadExchangeConverter`, which delegates to it) now rejects truncated (`< 4` bytes), negative, or out-of-bounds (`usernameSize > remaining`) username length prefixes with `DecodingException("Invalid username length")` before allocating the byte array, releases pooled `DataBuffer`s in `finally` / `doOnDiscard`, and joins fragmented `Flux<DataBuffer>` inputs in `decodeToMono` up to a 256 KiB cap (`DataBufferLimitException`). `BasicAuthenticationDecoder#decode` now uses the same length-validated UTF-8 decoding helper as `decodeToMono` (previously it hardcoded a 4-byte username length). Valid basic authentication payloads behave identically.
| web/src/main/java/org/springframework/security/web/util/matcher/ELRequestMatcher.java | Evaluate SpEL expressions with `SimpleEvaluationContext.forReadOnlyDataBinding().withInstanceMethods().withRootObject(...)` instead of `StandardEvaluationContext` (as upstream 7.0.x `5d28474a5cef`) | CVE-2026-59273 |
| web/src/test/java/org/springframework/security/web/util/matcher/ELRequestMatcherTests.java | Regression tests confirming type references (`T(...)`), `Object#getClass()`, and constructor expressions throw `SpelEvaluationException` | CVE-2026-59273 |

### Behaviour changes

- **CVE-2026-59273**: `ELRequestMatcher#createELContext` now uses a restricted `SimpleEvaluationContext` (`forReadOnlyDataBinding().withInstanceMethods()`) instead of `StandardEvaluationContext`. Expressions using `T(...)` type references, bean references (`@...`), constructor calls (`new ...`), or methods on `java.lang.Object` (such as `getClass()`) no longer work in `ELRequestMatcher` and now fail with `SpelEvaluationException`. Standard `ELRequestMatcherContext` instance methods (`hasIpAddress`, `hasHeader`) continue to work unchanged. Subclasses that intentionally require custom SpEL features must override `createELContext`.
| core/src/main/java/org/springframework/security/authentication/AbstractUserDetailsReactiveAuthenticationManager.java | Mitigate username-enumeration timing attacks in reactive authentication: run `PasswordEncoder#matches` on the configured scheduler against a lazily encoded dummy password when a user is not found (empty or `UsernameNotFoundException`) or against the user's password when pre-authentication checks fail; skip `matches` when credentials are `null`; reset cached dummy hash in `setPasswordEncoder` (as upstream 7.0.x `448c847b7fcc`) | CVE-2026-59329 |
| core/src/test/java/org/springframework/security/authentication/UserDetailsRepositoryReactiveAuthenticationManagerTests.java | Regression tests for timing-attack defense when user is not found (empty or `UsernameNotFoundException`), when account is locked, and when credentials are `null` | CVE-2026-59329 |

### Behaviour changes

- **CVE-2026-59329**: `AbstractUserDetailsReactiveAuthenticationManager` now invokes `PasswordEncoder#matches` on its configured `Scheduler` even when `retrieveUser` returns empty or errors with `UsernameNotFoundException` (matching against a lazily encoded dummy password) and when pre-authentication checks fail (locked, disabled, or expired account). `UsernameNotFoundException` from `retrieveUser` is translated to `BadCredentialsException("Invalid Credentials")`, matching the empty-`Mono` case; when credentials are `null`, `PasswordEncoder#matches` is skipped and `BadCredentialsException` (or the pre-authentication exception) is returned. Tests using a mock `PasswordEncoder` on a user-not-found path must stub `encode(...)` to return a non-null string.
| oauth2/oauth2-client/src/main/java/org/springframework/security/oauth2/client/registration/ClientRegistration.java | Remove `clientSecret` from `ClientRegistration#toString()` so client secrets are not exposed in logs or string representations (as upstream 7.0.x `60aede7fe3a4`) | CVE-2026-59400 |
| oauth2/oauth2-client/src/test/java/org/springframework/security/oauth2/client/registration/ClientRegistrationTests.java | Regression test verifying `ClientRegistration#toString()` does not contain the client secret or `clientSecret` field | CVE-2026-59400 |

### Behaviour changes

- **CVE-2026-59400**: `ClientRegistration#toString()` no longer includes `clientSecret`. Applications or tests parsing `ClientRegistration#toString()` output will no longer see `, clientSecret='...'`; `getClientSecret()` is unchanged.

- **CVE-2026-59270**: the embedded UnboundID LDAP server (`UnboundIdContainer`, and so `<ldap-server>`, `EmbeddedLdapServerContextSourceFactoryBean`, `ldapAuthentication().contextSource().root(...)`) now listens on the loopback address only; it is no longer reachable from other hosts. Applications (typically dev/test) that connected to it remotely must use a real LDAP server or a non-embedded setup. The hard-coded admin bind (`uid=admin,ou=system` / `secret`) is kept, as upstream; it is now only reachable locally.

- **CVE-2025-22228**: `BCryptPasswordEncoder.encode()` and `BCrypt.hashpw()` now throw `IllegalArgumentException` for passwords over 72 bytes. `matches()`/`checkpw()` on existing hashes still truncate and match (backwards compatibility, as upstream).

  Applications should validate password length (at most 72 bytes in UTF-8) before calling `PasswordEncoder#encode` and show a validation error instead of letting the `IllegalArgumentException` surface as an HTTP 500 (e.g. 25+ CJK characters already exceed 72 bytes).

- **CVE-2026-22746**: for disabled, locked or expired users, `AbstractUserDetailsAuthenticationProvider` now also invokes
  `additionalAuthenticationChecks` (for `DaoAuthenticationProvider`: password hashing) before throwing. The exception
  thrown is unchanged (the pre-authentication failure such as `DisabledException`/`LockedException`; an
  `AuthenticationException` from the additional checks is swallowed). Subclasses whose additional checks have side
  effects now see them for such users; call `setAlwaysPerformAdditionalChecksOnUser(false)` to restore the old behaviour.

- **CVE-2026-41706**: REDIRECT_URI cookies holding an absolute or protocol-relative URL (e.g. issued by an earlier version) are ignored, so the user lands on the default target once. New cookies hold only path and query.

- **HARDEN-3**: a forged/malformed non-Base64 REDIRECT_URI cookie no longer causes HTTP 500; it is ignored. Merge after CVE-2026-41706 (same file, branch based on it).

- **CVE-2026-40988**: SAML 2.0 REDIRECT-binding payloads (login `SAMLResponse`, logout request/response, AuthnRequest parsing) that inflate to more than 1 MiB are now rejected (`Saml2Exception`; `Saml2AuthenticationException` from `Saml2AuthenticationTokenConverter`) instead of being inflated without bound. Legitimate SAML messages are far below this limit; the limit is not configurable.
- **CVE-2026-41694**: SAML login (`OpenSamlAuthenticationProvider`, `OpenSaml4AuthenticationProvider`) and logout request/response validation now verify signatures before any decryption: a response whose signature fails is rejected immediately with its signature error (the `responseValidator`/`assertionValidator` and decrypters are not invoked), an assertion with an invalid signature is neither decrypted nor validated, and logout validators return only the signature errors (INVALID_SIGNATURE) instead of additionally reporting issuer/destination/subject errors or decryption failures. Custom decrypters therefore no longer run for unverified content.

### Security notices

- **CVE-2026-59276**: no functional change for valid input; `DigestAuthenticationFilter` (digest response, nonce signature) and `KeyBasedPersistenceTokenService` (key signature) now compare in constant time. Unlike upstream no public `Utf8#isEqual` is added to `spring-security-crypto`. `CsrfChannelInterceptor` (spring-security-messaging) still uses `String.equals` for the CSRF token (not changed by upstream either).

#### Security notice — CVE-2026-47838 (mitigated, not closed by default for servlet)

New public API `SubjectX500PrincipalExtractor` (`@since 5.7.14.1`), RDN-based and not regex-based; `SubjectDnX509PrincipalExtractor` is deprecated.

- Servlet: the default is unchanged (as in upstream 6.5.x). Applications using client-certificate authentication MUST call
  `http.x509().x509PrincipalExtractor(new SubjectX500PrincipalExtractor())`.
- `X509Configurer#subjectPrincipalRegex(...)` and the XML `subject-principal-regex` attribute still use the regex-based extractor and remain vulnerable.
- XML namespace users (5.7 has no `principal-extractor-ref`) must declare their own `X509AuthenticationFilter` bean with `principalExtractor` set to
  `SubjectX500PrincipalExtractor`.
- Behaviour change (reactive): `ServerHttpSecurity.x509()` now defaults to `SubjectX500PrincipalExtractor`; principal names may differ
  for unusual DNs (e.g. a CN embedded in another RDN value, multiple CNs: the most specific, left-most CN is returned).
- Behaviour change (CVE-2026-41003): the SAML POST-binding form `action` is now HTML-escaped (`&` becomes `&amp;`, quotes/angle brackets become entities); browsers decode this back, so legitimate URLs behave identically.
