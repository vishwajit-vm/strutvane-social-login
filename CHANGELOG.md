# @strutvane/social-login

## 0.3.5

### Patch Changes

- 6690bdc: Accepts @strutvane/framework 0.8: the peer range and `strutvane.compat` add `^0.8.0` (now `^0.3.0 || ^0.4.0 || ^0.5.0 || ^0.6.0 || ^0.7.0 || ^0.8.0`), so the package installs next to framework 0.8.0 and the 0.8 CLI loads it. The lower bound is unchanged.

## 0.3.4

### Patch Changes

- 0add8d9: Accepts @strutvane/framework 0.7: the peer range and `strutvane.compat` become `^0.3.0 || ^0.4.0 || ^0.5.0 || ^0.6.0 || ^0.7.0`, so the package installs next to framework 0.7.0 and the 0.7 CLI loads it. The lower bound is unchanged.

## 0.3.3

### Patch Changes

- dc02d55: Accepts `@strutvane/framework` 0.6. The peer range and `strutvane.compat` are now `^0.3.0 || ^0.4.0 || ^0.5.0 || ^0.6.0`, so the package installs next to framework 0.6 and the 0.6 CLI loads it (the CLI refuses a package whose compat range does not accept its version). No code change: framework 0.5 keeps working as before.

## 0.3.2

### Patch Changes

- Installer and boot messages for the acceptance run (D-12):
  
  - `node strut add social-login --providers github` run after an install without `--providers` (which wrote Google) now adds GitHub's block to `config/social-login.ts` when the file is still as the installer wrote it. A file you edited is kept, and the installer prints the block to paste for each provider it lacks. Before, the file was kept silently, so `.env` gained `GITHUB_*` keys that nothing read.
  - The "nothing is bound to SocialAccountsToken" boot warning now carries a `hint` with the next step, and the installer's last line says the same: bind an adapter over your own users, or remove the provider until you do. `@strutvane/auth` does not provide this binding yet. The package still binds no default, because a default would start sessions outside the app's identity system and could skip its second factor.

## 0.3.1

### Patch Changes

- Works with `@strutvane/framework` 0.5: the peer dependency and `strutvane.compat` now accept `^0.5.0` as well, so the 0.5 CLI installs the package (`node strut add social-login`, or `npm install @strutvane/social-login` then `node strut install:social-login`). The tests now run against framework 0.5.0. No code changes.

## 0.3.0

### Minor Changes

- a5cbddd: **Works with `@strutvane/framework` 0.3 and 0.4.** The peer dependency and `strutvane.compat` are now `^0.3.0 || ^0.4.0`. 0.2.0 declared `^0.2.0-next.6`, which npm and the CLI (exit 7, `incompatible_package`) refuse in a 0.3 or 0.4 app. No API changes: the sign-in routes stay at `/auth/{provider}/redirect` and `/auth/{provider}/callback` (browser redirects, not part of the `/api` prefix).

## 0.2.0

### Minor Changes

- c7960e9: **First release: "Sign in with Google / Microsoft / GitHub / Apple" for Strutvane apps (Laravel Socialite for TypeScript), on `@strutvane/framework` 0.2.**
  
  - **Flow:** OAuth 2.1 / OpenID Connect authorization code with PKCE `S256`, `state` and `nonce` in a sealed, per-provider `__Host-` cookie; `state` is single use (framework cache); routes `GET /auth/{provider}/redirect` and `/callback` served through `http.onRequest` (`socialLogin.routes`, after `auth.identity`).
  - **ID tokens:** signature from the provider's cached JWKS (`RS256`/`ES256` only, no header keys, rotation-aware), exact issuer, audience/`azp`, `exp`/`iat`/`nbf` with skew, nonce.
  - **Providers:** Google (`email_verified`, Workspace `hd` allow-list), Microsoft (per-tenant issuer, `organizations`/`consumers`/`common`/tenant id, `allowedTenants`, `tid/oid` identity, emails verified only with `xms_edov`), GitHub (numeric id, primary verified email from `/user/emails`), Apple (form post with a same-site hand-over, `ES256` client-secret JWT, nonce-bound code).
  - **Accounts:** the `SocialAccounts` contract (`SocialAccountsToken`); never auto-links; verified emails only; an existing email is refused with `social_account_exists`; linking (`intent=link`) needs the same user, re-authenticated within `reauthMinutes`; registration off by default.
  - **Errors:** `social_*` codes (RFC-0003), failures redirect to `redirects.failure?error=<code>`; nothing secret is logged.
  - **Installer** (`node strut install:social-login --providers google,github`): `config/social-login.ts`, `config/index.ts` key `socialLogin`, empty `.env`/`.env.example` keys, `bootstrap/providers.ts`; idempotent and reversible.
  - **Testing:** `@strutvane/social-login/testing` with a fake OIDC/OAuth provider and an in-memory account store.

### Patch Changes

- First plain 0.x release (no `-next` tag). `@strutvane/framework` is now a peer at `^0.2.0-next.6`, the version npm serves as `latest`, and the package is built and tested against it.
- 35a9da1: Stricter defaults for sign-in state, request limits and email matching.
  
  - Provider emails now use the same canonical form as `@strutvane/auth`: trimmed, Unicode NFC, lower-case, and refused when they contain any control, format or other `\p{C}` character (zero-width spaces, bidi marks). Two spellings of one address now always reach the same account.
  - `GET /auth/{provider}/redirect` and the callback (including Apple's `POST`) are limited per client address (IPv6 per `/64`), 30 per minute by default (`throttle.maxAttempts` / `throttle.decaySeconds`). Over the limit, the browser lands on the failure page with the new `social_rate_limited` code and a `Retry-After` header.
  - Outside `APP_ENV=local` and `testing`, the boot now requires a cache store that is not a `memory` one (`social_login_shared_cache_required`, with a hint: `CACHE_STORE=file` or a shared store). The new `cacheStore` setting picks a named store (`social_login_cache_store_unknown` if it does not exist). The in-process store is kept for local development and tests.
  - Docs: do not enable social sign-in together with `@strutvane/auth` until the account contract moves into the framework and auth binds it.

## 0.2.0-next.0

### Minor Changes

- **First release: "Sign in with Google / Microsoft / GitHub / Apple" for Strutvane apps (Laravel Socialite for TypeScript), on `@strutvane/framework` 0.2.**
  
  - **Flow:** OAuth 2.1 / OpenID Connect authorization code with PKCE `S256`, `state` and `nonce` in a sealed, per-provider `__Host-` cookie; `state` is single use (framework cache); routes `GET /auth/{provider}/redirect` and `/callback` served through `http.onRequest` (`socialLogin.routes`, after `auth.identity`).
  - **ID tokens:** signature from the provider's cached JWKS (`RS256`/`ES256` only, no header keys, rotation-aware), exact issuer, audience/`azp`, `exp`/`iat`/`nbf` with skew, nonce.
  - **Providers:** Google (`email_verified`, Workspace `hd` allow-list), Microsoft (per-tenant issuer, `organizations`/`consumers`/`common`/tenant id, `allowedTenants`, `tid/oid` identity, emails verified only with `xms_edov`), GitHub (numeric id, primary verified email from `/user/emails`), Apple (form post with a same-site hand-over, `ES256` client-secret JWT, nonce-bound code).
  - **Accounts:** the `SocialAccounts` contract (`SocialAccountsToken`); never auto-links; verified emails only; an existing email is refused with `social_account_exists`; linking (`intent=link`) needs the same user, re-authenticated within `reauthMinutes`; registration off by default.
  - **Errors:** `social_*` codes (RFC-0003), failures redirect to `redirects.failure?error=<code>`; nothing secret is logged.
  - **Installer** (`node strut install:social-login --providers google,github`): `config/social-login.ts`, `config/index.ts` key `socialLogin`, empty `.env`/`.env.example` keys, `bootstrap/providers.ts`; idempotent and reversible.
  - **Testing:** `@strutvane/social-login/testing` with a fake OIDC/OAuth provider and an in-memory account store.
