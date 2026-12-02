/**
 * Email parity with `@strutvane/auth`: a provider's email claim must resolve to exactly the string
 * auth would store and look up for the same address. Otherwise two spellings of one address
 * (NFC vs NFD, or with an invisible character) could reach different accounts. The whole class is
 * covered: a table of every `\p{C}` sub-category plus canonical-equivalence pairs, and a property
 * test over arbitrary Unicode that the two rules never disagree.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { primaryEmail } from '../src/providers/github.ts'
import { normalizeEmail } from '../src/providers/profile.ts'
import { authParseEmail } from './fixtures/auth-email-rule.ts'

/** What auth would resolve `value` to, in this package's `null` convention. */
const auth = (value: unknown): string | null => authParseEmail(value) ?? null

/** `é` as one code point (NFC). */
const NFC_JOSE = 'jos\u00e9@example.test'
/** `e` followed by a combining acute accent (NFD): renders the same. */
const NFD_JOSE = 'jose\u0301@example.test'

describe('normalizeEmail matches @strutvane/auth', () => {
  const table: readonly (readonly [string, string, string | null])[] = [
    ['plain', 'ada@example.test', 'ada@example.test'],
    ['case and spaces', '  Ada@Example.TEST ', 'ada@example.test'],
    ['NFC form', NFC_JOSE, NFC_JOSE],
    ['NFD form resolves to the NFC form', NFD_JOSE, NFC_JOSE],
    ['NFD domain', 'ada@exa\u0301mple.test', 'ada@ex\u00e1mple.test'],
    ['upper-case NFD', 'JOSE\u0301@EXAMPLE.TEST', NFC_JOSE],
    ['Kelvin sign becomes K under NFC', '\u212aelvin@example.test', 'kelvin@example.test'],
    ['zero-width space (Cf)', 'ada\u200b@example.test', null],
    ['zero-width joiner (Cf)', 'ad\u200da@example.test', null],
    ['zero-width non-joiner (Cf)', 'ada@exam\u200cple.test', null],
    ['byte order mark inside (Cf)', 'ada\ufeff@example.test', null],
    [
      'leading byte order mark is trimmed, as in auth',
      '\ufeffada@example.test',
      'ada@example.test',
    ],
    ['soft hyphen (Cf)', 'ada\u00ad@example.test', null],
    ['word joiner (Cf)', 'ada@example\u2060.test', null],
    ['left-to-right mark (Cf)', 'ada\u200e@example.test', null],
    ['right-to-left override (Cf)', 'ada\u202e@example.test', null],
    ['bidi isolate (Cf)', '\u2066ada@example.test', null],
    ['tag character (Cf)', 'ada\u{e0041}@example.test', null],
    ['NUL (Cc)', 'ada\u0000@example.test', null],
    ['DEL (Cc)', 'ada\u007f@example.test', null],
    ['C1 control (Cc)', 'ada\u0085@example.test', null],
    ['private use (Co)', 'ada\ue000@example.test', null],
    ['lone surrogate (Cs)', 'ada\ud800@example.test', null],
    ['unassigned (Cn)', 'ada\u0378@example.test', null],
    ['no dotted domain', 'ada@localhost', null],
    ['one-letter top-level domain', 'ada@b.c', null],
    ['two @', 'a@b@example.test', null],
    ['inner space', 'a b@example.test', null],
    ['local part too long', `${'a'.repeat(65)}@example.test`, null],
    ['over 254 characters before trimming', `${' '.repeat(250)}ada@example.test`, null],
  ]

  it.each(table)('%s', (_label, input, expected) => {
    expect(normalizeEmail(input)).toBe(expected)
    expect(normalizeEmail(input)).toBe(auth(input))
  })

  it('NFC and NFD spellings of one address resolve to the same string, as in auth', () => {
    expect(normalizeEmail(NFD_JOSE)).toBe(normalizeEmail(NFC_JOSE))
    expect(auth(NFD_JOSE)).toBe(auth(NFC_JOSE))
  })

  it('a provider email reaches the account lookup in auth form (GitHub /user/emails)', () => {
    expect(primaryEmail([{ email: NFD_JOSE, primary: true, verified: true }])).toEqual({
      email: NFC_JOSE,
      verified: true,
    })
    expect(
      primaryEmail([{ email: 'ada\u200b@example.test', primary: true, verified: true }]),
    ).toEqual({ email: null, verified: false })
  })

  it('never disagrees with auth on arbitrary Unicode', () => {
    const unicodeish = fc.oneof(
      fc.string({ unit: 'binary', maxLength: 80 }),
      fc
        .tuple(
          fc.string({ unit: 'grapheme', minLength: 1, maxLength: 20 }),
          fc.string({ unit: 'grapheme', minLength: 1, maxLength: 20 }),
          fc.constantFrom('test', 'example', 'co'),
        )
        .map(([local, domain, tld]) => `${local}@${domain}.${tld}`),
    )
    fc.assert(
      fc.property(unicodeish, (value) => {
        expect(normalizeEmail(value)).toBe(auth(value))
        expect(normalizeEmail(value.normalize('NFD'))).toBe(auth(value.normalize('NFD')))
      }),
      { numRuns: 500 },
    )
  })
})
