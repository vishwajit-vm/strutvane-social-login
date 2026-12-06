---
"@strutvane/social-login": minor
---

**Works with `@strutvane/framework` 0.3 and 0.4.** The peer dependency and `strutvane.compat` are now `^0.3.0 || ^0.4.0`. 0.2.0 declared `^0.2.0-next.6`, which npm and the CLI (exit 7, `incompatible_package`) refuse in a 0.3 or 0.4 app. No API changes: the sign-in routes stay at `/auth/{provider}/redirect` and `/auth/{provider}/callback` (browser redirects, not part of the `/api` prefix).
