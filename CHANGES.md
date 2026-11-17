# ltsboot changes

## 5.7.14.1 (unreleased)

All files changed relative to the base tag are listed here.

| File | Change | CVE/Issue |
|---|---|---|
| web/src/main/java/org/springframework/security/web/util/OnCommittedResponseWrapper.java | Override setHeader/setIntHeader/addIntHeader to track Content-Length | CVE-2026-22732 |
| web/src/test/java/org/springframework/security/web/util/OnCommittedResponseWrapperTests.java | Regression tests for Content-Length via setHeader/setIntHeader/addIntHeader | CVE-2026-22732 |
