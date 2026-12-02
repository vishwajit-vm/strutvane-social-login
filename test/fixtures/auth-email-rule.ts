/**
 * `@strutvane/auth`'s email rule, copied verbatim as a test fixture.
 *
 * Source: strutvane-auth `src/engine/password/email.ts` (`normalizeEmail` + `parseEmail`), branch
 * `fix/hardening-2`, last changed in 82436a9; copied 2026-11-27. This package must not import
 * `@strutvane/auth` (add-ons never import each other), so the rule is duplicated here and in
 * `src/providers/profile.ts`, and `test/email-parity.test.ts` proves the two agree. When auth's
 * rule changes, update this copy in the same change as `profile.ts`.
 */

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$/

/** auth: trim, NFC-normalise and lower-case an email. */
export function authNormalizeEmail(email: string): string {
  return email.trim().normalize('NFC').toLowerCase()
}

/** auth: control, format, surrogate, private-use and unassigned characters. */
const INVISIBLE = /\p{C}/u

/** auth: normalise and validate; `undefined` when `value` is not a plausible email. */
export function authParseEmail(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 254) return undefined
  const email = authNormalizeEmail(value)
  return EMAIL.test(email) && !INVISIBLE.test(email) ? email : undefined
}
