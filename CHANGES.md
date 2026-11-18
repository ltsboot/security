# ltsboot changes

## 5.7.14.1 (unreleased)

All files changed relative to the base tag are listed here.

| File | Change | CVE/Issue |
|---|---|---|
| web/src/main/java/org/springframework/security/web/savedrequest/CookieRequestCache.java | Store only the relative URI in the REDIRECT_URI cookie; ignore cookie values that are not relative paths; take scheme/host/port from the current request; UTF-8 encoding | CVE-2026-41706 |
| web/src/main/java/org/springframework/security/web/server/savedrequest/CookieServerRequestCache.java | Ignore cookie values that are not relative paths; UTF-8 encoding | CVE-2026-41706 |

Behaviour changes (CVE-2026-41706): REDIRECT_URI cookies holding an absolute or protocol-relative URL (e.g. issued by an earlier version) are ignored, so the user lands on the default target once. New cookies hold only path and query.
