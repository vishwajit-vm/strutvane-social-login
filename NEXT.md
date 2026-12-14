# NEXT: social-login `fix/framework-0.3-0.4`

## `fix/acceptance-1214` (2026-12-14, agent for the account A coordinator): 0.3.2, D-12, PR open, not merged

Acceptance D-12 (Docker report 2026-12-13): `--social github` gave a Google-only config, and boot warned "nothing is bound to SocialAccountsToken".
- **Who binds `SocialAccountsToken`:** nobody yet, by design. The contract lives here; the plan (design outline below) moves it into `@strutvane/framework` and has `@strutvane/auth` bind it, finishing through auth's first-factor step. The hub integration map (`docs/17`) has no `SocialAccountsToken` row yet. A default binding here was rejected: it would start sessions outside the app's identity system and could skip 2FA.
- `--providers`: the framework CLI already hands `--providers github` to the installer as `{ providers: 'github' }` (framework `src/console/framework/parse.ts` extra flags, `commands/packages.ts` `answers: ctx.extraFlags`); the acceptance config was Google-only because create-strutvane ran `add` without the flag. New here: a re-run with new `--providers` adds their blocks to an unedited `config/social-login.ts`; an edited one is kept and the installer prints each missing block.
- The boot warning carries a `hint` (bind an adapter or remove the provider; auth doesn't bind it yet); the installer's last line says the same.
- Tests: GitHub-only install, re-run adds GitHub after Google (idempotent), edited config kept with one warning per missing provider, the warning's hint.
- Gate (Windows, *agent-reported*): `npm run ci` exit 0, 15 files, 329 tests, coverage 98.11 / 93.92 / 98.1 / 98.81, build OK.
- Not verified: a real `node strut add @strutvane/social-login --providers github` in an app (the CLI pass-through was checked by reading framework 0.5 source only).
- Other repos: create-strutvane must pass the picked providers (`--providers <list>`) when it runs or prints the add command; auth + framework need the RFC above before auth can bind the token.

## `chore/framework-0.5` (2026-12-13, agent for the account A coordinator): 0.3.1, PR open, not merged

Goal: accept `@strutvane/framework` 0.5.0 (live on npm), whose CLI refuses add-ons whose `strutvane.compat` doesn't accept 0.5.
- Peer and `strutvane.compat`: `^0.3.0 || ^0.4.0` → `^0.3.0 || ^0.4.0 || ^0.5.0`; dev `@strutvane/framework` `0.5.0` (lockfile from the registry, no `file:`/`link:`).
- Checked against framework 0.5.0's CHANGELOG (CSRF Origin check on unsafe requests with the session cookie, `install:<name>`, query cancel keys, screen registry): no code change needed. README install section now shows `node strut add social-login --providers …` and notes `install:social-login` (framework 0.5+); CLAUDE.md status updated.
- Patch changeset, `changeset version` → 0.3.1 (from 0.3.0); lockfile root version bumped.
- Gate (Windows, Node 24.21.0, npm 11.19.0, *agent-reported*): `npm run ci` 3× in a row against 0.5.0 (before versioning): 15 files, 326 tests passed each; once more after `changeset version`: 326 passed, coverage 98.08 / 93.89 / 98.05 / 98.79, build OK. `npm audit --omit=dev --audit-level=high`: 0. Apple's cross-site `form_post` callback checked against the 0.5 CSRF change: it applies only to unsafe requests that carry the session cookie, which already needed a token before 0.5. Logs: `packages/_work/_gate-logs/social-login-05-*`.
- Next: the coordinator re-runs the gate, merges the PR (the release workflow then stages 0.3.1), the lead approves on npm, then GitHub Release v0.3.1.

## Branch `fix/framework-0.3-0.4` (2026-12-06)

Goal: install into framework 0.3 / 0.4 apps (0.2.0 declared `^0.2.0-next.6`: npm peer conflict, CLI exit 7).

- Peer + `strutvane.compat` `^0.3.0 || ^0.4.0`; dev `@strutvane/framework` `^0.3.4` (lockfile from the registry). No code change was needed: routes stay `/auth/{provider}/…` (browser redirects, outside `/api`); installer edits checked against a real 0.3 app's files.
- Changeset `framework-0-3-0-4.md` (minor → 0.3.0; no pre mode).
- Gate (Windows, Node 24.21.0, npm 11.19.0, Docker not used; *agent-reported*): `npm run ci` on 0.3.4 and on a 0.4.0 tarball: 15 files, 326 tests each. Logs: `packages/_work/_test-logs/social-login-03-*`.


## 2026-12-02: release preparation for `0.2.0` (plain 0.x fix release)

- Merged `origin/chore/copyright-holder` (decision #136: copyright holder, TRADEMARKS.md).
- `@strutvane/framework`: dev `0.2.0-next.6` (npm `latest` on 2026-12-02), peer and `strutvane.compat`
  `^0.2.0-next.6`. The range does not accept framework 0.3.x: widen it (and re-test) once 0.3.0 is out.
- Changesets pre mode exited; `changeset version` gave **0.2.0** (live today: 0.2.0-next.0).
- README status updated; example credentials in tests and docs carry `// trufflehog:ignore`.
- `npm ci` then `npm run ci` 3x in a row, all exit 0: 15 files, 326 tests, coverage 98.08 / 93.89 / 98.05 / 98.79.
- PR to `main` from the single-commit branch `release/0.2.0`; not merged.

## 2026-11-27 work (committed in 35a9da1)

### Done
1. **Email canonical form = auth's** (`src/providers/profile.ts`): trim, NFC, lower-case, refuse any
   `\p{C}` (Cc, Cf incl. zero-width/bidi/BOM inside, Cs, Co, Cn), auth's shape regex and the
   254-character cap. Auth's rule is copied as `test/fixtures/auth-email-rule.ts` (source comment:
   auth `src/engine/password/email.ts`, branch `fix/hardening-2`, 82436a9). `test/email-parity.test.ts`:
   table over every `\p{C}` sub-category and NFC/NFD pairs, plus a property test that the two rules
   never disagree. Side effect: one-letter TLDs (`a@b.c`) are no longer accepted (auth refuses them too).
2. **Per-client limits** on `GET {path}/{provider}/redirect` and the callback (GET and Apple POST):
   `src/flow/rate-limit.ts` (fixed window over the framework `CacheStore.increment`, hashed keys;
   bounded in-process limiter for local/testing). Bucket = IPv4 address, IPv6 `/64`, or one shared
   `unknown` bucket when the payload has no `clientAddress`. Counted before any work; a limiter error
   ends as `internal_error`. New code `social_rate_limited` (429) + `Retry-After`. Config
   `throttle.{maxAttempts,decaySeconds}` (default 30/60, no off switch). The framework's limiter is
   route middleware only (these routes are answered in `http.onRequest`), so it could not be reused;
   the `/64` rule mirrors auth's `rateLimitSubject`.
3. **Shared cache required outside local/testing** (`src/flow/store.ts`, `provider.ts`): the boot
   throws the framework `BootError` `social_login_shared_cache_required` (no cache bound, or the store's
   driver is `memory`) with a hint (`CACHE_STORE=file`, or a shared store), and
   `social_login_cache_store_unknown` for a wrong `cacheStore`. New config `cacheStore` (a named
   store). `memoryReplayGuard` / `memoryRateLimiter` only when `APP_ENV` is `local` or `testing`.
   The old "warn and continue per process" path is gone.
4. **README**: a top note that apps must not enable social sign-in together with `@strutvane/auth`
   yet; new sections "Cache store (required in production)" and "Rate limits"; config rows; security
   rows; `social_rate_limited` in the codes table; `findByEmail` documents the canonical form.
5. Changeset `.changeset/social-login-hardening-2.md` (patch, pre `next`).

## How to verify
- `npm ci`, then `npm run ci` 3x (results below), `node ../tooling/canonical/.github/scripts/check-code-rules.mjs`.
- Focused: `npx vitest run test/email-parity.test.ts test/rate-limit.test.ts test/provider.test.ts test/config.test.ts`.

## Results
- Plain `npm ci` clean. `npm run ci` 3x in a row green (Windows, 2026-11-27): 326 tests / 15 files each run, coverage 98.08 / 93.89 / 98.05 / 98.79 (stmts/branches/funcs/lines), tsdown build OK *(agent-reported until the coordinator re-runs it)*.
- `check-code-rules.mjs` (hub tooling copy): OK.
- Not run this time: publint / attw / `npm pack` checks, `check-deps.mjs`.

## Left / next
1. Commit (identity check first), push the branch, coordinator re-runs the gate 3x, then
   `changeset version` and merge (release-enabled `main`).
2. The new boot rule changes behaviour for apps running `APP_ENV=production` on the default `memory`
   cache: call it out in the release notes (it is in the changeset).
3. Framework follow-up (no issue yet): a public per-key limiter and client-bucket helper in
   `@strutvane/framework` would remove the copy of the `/64` rule here and in auth.
4. Design below (needs an RFC in the hub before code).

## Design outline: `SocialAccounts` in the framework, bound by auth (draft, not built)
Goal: apps can use social sign-in with `@strutvane/auth` without a hand-written adapter, and a social
sign-in always passes through auth's own first-factor completion, so 2FA and every other auth rule
still apply.

1. **Contract moves to the framework.** `SocialAccounts`, its input/output types and
   `SocialAccountsToken` move to `@strutvane/framework/contracts` (types) and the framework's tokens
   (RFC in the hub, integration-map row "container token: SocialAccountsToken, provided by the
   identity package, used by social-login"). social-login re-exports them for one minor version, then
   imports them only from the framework. Auth never imports social-login.
2. **Auth binds it.** `@strutvane/auth` registers `SocialAccountsToken` when installed (and when its
   `social` feature is on, default off). Its implementation:
   - `findByIdentity` / `link`: a new `auth_identities` table (`provider`, `subject`, `user_id`,
     unique `(provider, subject)`, created/last-used timestamps), with atomic insert-or-conflict.
   - `findByEmail`: auth's own lookup on its stored canonical email (same rule as here; the parity
     test keeps them in step).
   - `createUser`: a passwordless user (no password hash; `email_verified_at` set because the
     provider verified it), respecting auth's registration setting and tenant rules.
   - `currentUser`: auth's session with its `authenticatedAt` (for the re-auth window on linking).
   - `signIn`: **never starts a session directly.** It calls auth's `completeFirstFactor({ userId,
     method: 'social', provider })`, the same step a password sign-in reaches after the password check:
     if the user has 2FA, the answer is a `redirectTo` to the challenge with a pending (not
     authenticated) state; otherwise auth issues a fresh session id. Lockouts, disabled users,
     audit events and session rotation all come from that one path.
3. **Order and installer.** social-login's `http.onRequest` handler stays after `auth.identity`. The
   installer gets an `enhances: auth` note only to tell the developer to turn on auth's `social`
   feature; it writes no glue code.
4. **Events.** Auth emits `auth.social.linked` / `auth.social.signed_in` domain events (integration
   map section 5 rows), so social-login needs none of its own.
5. **Until then:** README tells apps not to combine the two (done in this change).
6. **Tests to write then:** cross-package e2e in a skeleton app (sign in with a 2FA user lands on the
   challenge, never a session); identity uniqueness under concurrent callbacks against real Postgres
   and SQLite; contract type tests in the framework.

---

# Earlier: social-login v2 (`v2/social-login`), 2026-11-18

Branch `v2/social-login`, from the placeholder `main` (75e7744). Not pushed by this agent (the
coordinator pushed a WIP safety commit, 61110a5). Version `0.2.0-next.0` (pre `next`).

## Done
- Scaffold: canonical files copied from strutvane-tooling (no `.github/` yet: tooling sync).
- Code: OAuth 2.1/OIDC flow (PKCE S256, state, nonce, sealed per-provider `__Host-` cookie,
  single-use state via the framework cache), ID token validation with a JWKS cache, drivers for
  Google, Microsoft (tenant rules, `xms_edov`), GitHub (`/user/emails`), Apple (form post +
  same-site hand-over, ES256 client secret); account rules (never auto-link, verified emails only,
  re-auth to link); provider (`http.onRequest`), installer, `./testing` (fake provider, memory
  accounts).
- Tests: flows, attack suites, units, fuzz (found and fixed: a sealed `null` crashed `openFlow`),
  kernel integration, installer via the devkit, type tests.
- Docs: README (Socialite-style + threat model), CLAUDE.md, CHANGELOG (changeset), this file,
  RELEASE-READINESS rows.

## How it was verified
- Dev-depends on the published `@strutvane/framework` 0.2.0-next.1; lockfile refreshed from the
  registry; `npm ci` clean; `check-deps.mjs` OK.
- `npm run ci` 3x in a row green (Windows, Node 24.21): 247 tests / 13 files, coverage
  97.98/93.73/97.92/98.78 *(agent-reported)*.
- `check-package.mjs` (32 files), publint 0.3.25 --strict, attw 0.18.5 esm-only,
  `npm audit --omit=dev --audit-level=high` (0), `check-code-rules.mjs`.

## Open decisions (project lead)
1. **Where the account contract lives.** `SocialAccounts` + `SocialAccountsToken` are defined in
   this package, so today the *app* binds them. For `@strutvane/auth` to provide them (the normal
   setup) without importing an add-on, the contract and token should move to
   `@strutvane/framework/contracts` + framework tokens (needs an RFC and an integration-map row).
   Auth v2 also needs: an identities table (provider, subject, user), a passwordless user create,
   and a session start for a verified external identity (method `social`, keeping 2FA).
2. **Installer `enhances`.** With auth present, should the installer write glue
   (`app/providers/social-accounts.ts`) over auth's engine? Blocked on (1).
3. **Domain events** (`auth.social.linked`, `…signed_in`) for audit: not emitted yet; need
   integration-map §5 rows.
4. **Unlinking** (`DELETE /auth/{provider}`): not built; needs the contract to grow `unlink`.
5. **Apple PKCE** is *(unverified)*: Apple's docs list no `code_verifier`; the nonce binds the code.
6. **Shared patch helpers:** `src/install/patch.ts` duplicates log-viewer's; move to the devkit.
7. The catalogue entry says `frameworkRange: ^1.0`; this package declares `compat ^0.2.0-next.0`.

## Next
1. Tooling: add the repo to the strutvane-tooling sync manifest (workflows, scripts).
2. R3: `security-reviewer` pass on this package; R6: installer e2e in a skeleton app.
3. Decisions above.
