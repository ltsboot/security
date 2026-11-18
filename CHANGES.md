# ltsboot changes

## 5.7.14.1 (unreleased)

All files changed relative to the base tag are listed here.

| File | Change | CVE/Issue |
|---|---|---|
| core/src/main/java/org/springframework/security/authentication/dao/AbstractUserDetailsAuthenticationProvider.java | Run `additionalAuthenticationChecks` (password matching) even when pre-authentication checks fail; new `setAlwaysPerformAdditionalChecksOnUser` (default `true`) | CVE-2026-22746 |
| core/src/test/java/org/springframework/security/authentication/dao/DaoAuthenticationProviderTests.java | Regression tests for the above | CVE-2026-22746 |

### Behaviour changes

- CVE-2026-22746: for disabled, locked or expired users, `AbstractUserDetailsAuthenticationProvider` now also invokes
  `additionalAuthenticationChecks` (for `DaoAuthenticationProvider`: password hashing) before throwing. The exception
  thrown is unchanged (the pre-authentication failure such as `DisabledException`/`LockedException`; an
  `AuthenticationException` from the additional checks is swallowed). Subclasses whose additional checks have side
  effects now see them for such users; call `setAlwaysPerformAdditionalChecksOnUser(false)` to restore the old behaviour.
