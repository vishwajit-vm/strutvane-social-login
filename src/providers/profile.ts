/**
 * Turning provider claims into profile fields, defensively: providers are trusted for identity,
 * but their free-text fields (names) are user-controlled and end up in the app's UI and database.
 *
 * @module
 */

/**
 * The email shape `@strutvane/auth` accepts (one `@`, a dotted domain, no whitespace). Kept
 * identical to auth's `src/engine/password/email.ts` on purpose: see {@link normalizeEmail}.
 */
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$/

/**
 * Control, format (zero-width, soft hyphen, bidi marks), surrogate, private-use and unassigned
 * characters (`\p{C}`). None belongs in an address, and each would let `admin<U+200B>@acme.test`
 * become a different string that renders exactly like `admin@acme.test`.
 */
const INVISIBLE = /\p{C}/u

/** Longest raw claim accepted (RFC 5321 path limit), checked before any normalisation. */
const MAX_EMAIL_LENGTH = 254

/**
 * The canonical form of an email claim, or `null` when the claim is missing or not an email.
 *
 * Canonical form: trimmed, Unicode NFC, lower-cased; anything containing a `\p{C}` character is
 * refused rather than cleaned. This is exactly `@strutvane/auth`'s rule (`parseEmail`), because the
 * email from a provider is compared with the emails auth stored: if the two packages disagreed,
 * `Ada@x.test` written in NFD form, or with a zero-width character, could look up a different
 * account than the one auth would find for the same address. `test/email-parity.test.ts` holds the
 * two rules side by side and fails when they drift.
 *
 * @example
 * normalizeEmail(' Ada@Example.COM ') // 'ada@example.com'
 * normalizeEmail('ada' + String.fromCodePoint(0x200b) + '@example.com') // null (zero-width space)
 */
export function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > MAX_EMAIL_LENGTH) return null
  const email = value.trim().normalize('NFC').toLowerCase()
  return EMAIL.test(email) && !INVISIBLE.test(email) ? email : null
}

/**
 * A display name: control characters removed, whitespace collapsed, at most 200 characters, or
 * `null` when nothing is left.
 *
 * @example
 * displayName('  Ada\u0000 Lovelace ') // 'Ada Lovelace'
 */
export function displayName(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const clean = value
    .replace(/[\p{Cc}\p{Cf}]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 200)
  return clean === '' ? null : clean
}

/**
 * Read a boolean claim that some providers send as a string (Apple: `"true"`).
 *
 * @example
 * booleanClaim('true') // true
 */
export function booleanClaim(value: unknown): boolean {
  return value === true || value === 'true'
}
