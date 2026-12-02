/**
 * Per-client attempt limits: the bucket rule (IPv4 exact, IPv6 per /64, unknown shared), both
 * limiters (the framework's real memory and file cache stores, and the in-process one), and the
 * handler applying them to every social route before any work is done.
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createCacheManager } from '@strutvane/framework'
import { createTestClock } from '@strutvane/framework/core'
import fc from 'fast-check'
import { afterEach, describe, expect, it } from 'vitest'
import {
  cacheRateLimiter,
  DEFAULT_RATE_LIMIT,
  memoryRateLimiter,
  type RateLimitCacheStore,
  type RateLimiter,
  rateLimitBucket,
} from '../src/flow/rate-limit.ts'
import { APP, errorOf, formPost, harness, USERS } from './helpers.ts'

describe('rateLimitBucket', () => {
  const table: readonly (readonly [string | undefined, string])[] = [
    ['203.0.113.7', '203.0.113.7'],
    [' 203.0.113.7 ', '203.0.113.7'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['::FFFF:203.0.113.7', '203.0.113.7'],
    ['2001:db8:1:2::1', '2001:db8:1:2::/64'],
    ['2001:db8:1:2:ffff:ffff:ffff:ffff', '2001:db8:1:2::/64'],
    ['2001:0DB8:0001:0002:0:0:0:9', '2001:db8:1:2::/64'],
    ['[2001:db8:1:2::1]', '2001:db8:1:2::/64'],
    ['fe80::1%eth0', 'fe80:0:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
    ['64:ff9b::192.0.2.1', '64:ff9b:0:0::/64'],
    ['2001:db8:1:2:3:4:192.0.2.1', '2001:db8:1:2::/64'],
    [undefined, 'unknown'],
    ['', 'unknown'],
    ['not-an-ip', 'unknown'],
    ['203.0.113.7:443', 'unknown'],
    ['999.1.1.1', 'unknown'],
  ]
  it.each(table)('%s -> %s', (address, bucket) => {
    expect(rateLimitBucket(address)).toBe(bucket)
  })

  it('every address in one IPv6 /64 shares a bucket (rotation inside a /64 gains nothing)', () => {
    const group = fc.integer({ min: 0, max: 0xffff }).map((n) => n.toString(16))
    fc.assert(
      fc.property(fc.array(group, { minLength: 4, maxLength: 4 }), (tail) => {
        expect(rateLimitBucket(`2001:db8:aa:bb:${tail.join(':')}`)).toBe('2001:db8:aa:bb::/64')
      }),
      { numRuns: 200 },
    )
  })

  it('never throws on arbitrary input', () => {
    fc.assert(
      fc.property(fc.string(), (value) => {
        expect(typeof rateLimitBucket(value)).toBe('string')
      }),
      { numRuns: 300 },
    )
  })
})

/** Run `n` attempts and return how many were allowed. */
async function allowedOf(limiter: RateLimiter, bucket: string, n: number): Promise<number> {
  let allowed = 0
  for (let i = 0; i < n; i++) if ((await limiter.hit(bucket)).allowed) allowed++
  return allowed
}

interface LimiterUnderTest {
  readonly limiter: RateLimiter
  readonly advance: (ms: number) => void
}

describe('limiters', () => {
  const rule = { maxAttempts: 3, decaySeconds: 60 }
  let dir: string | undefined
  afterEach(async () => {
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
    dir = undefined
  })

  const kinds: readonly (readonly [string, () => Promise<LimiterUnderTest>])[] = [
    [
      'in-process',
      async () => {
        const clock = createTestClock()
        return {
          limiter: memoryRateLimiter(rule, { now: () => clock.now() }),
          advance: (ms) => clock.advance(ms),
        }
      },
    ],
    [
      'framework memory cache store',
      async () => {
        const clock = createTestClock()
        const manager = createCacheManager({
          basePath: tmpdir(),
          clock,
          config: { default: 'memory' },
        })
        return {
          limiter: cacheRateLimiter(manager.store(), rule),
          advance: (ms) => clock.advance(ms),
        }
      },
    ],
    [
      'framework file cache store',
      async () => {
        const clock = createTestClock()
        dir = await mkdtemp(join(tmpdir(), 'social-login-throttle-'))
        const manager = createCacheManager({
          basePath: dir,
          clock,
          config: { default: 'file', stores: { file: { driver: 'file' } } },
        })
        return {
          limiter: cacheRateLimiter(manager.store(), rule),
          advance: (ms) => clock.advance(ms),
        }
      },
    ],
  ]

  it.each(kinds)('%s: maxAttempts per window, then refused with a retry time', async (_k, make) => {
    const { limiter, advance } = await make()
    expect(await allowedOf(limiter, 'redirect:203.0.113.7', 3)).toBe(3)
    const refused = await limiter.hit('redirect:203.0.113.7')
    expect(refused.allowed).toBe(false)
    expect(refused.retryAfterSeconds).toBeGreaterThanOrEqual(1)
    expect(refused.retryAfterSeconds).toBeLessThanOrEqual(60)
    // Other buckets are independent.
    expect((await limiter.hit('redirect:198.51.100.1')).allowed).toBe(true)
    expect((await limiter.hit('callback:203.0.113.7')).allowed).toBe(true)
    // A new window starts after decaySeconds.
    advance(61_000)
    expect((await limiter.hit('redirect:203.0.113.7')).allowed).toBe(true)
  })

  it('cache limiter keys are hashed: the address never appears in the store key', async () => {
    const keys: string[] = []
    const store: RateLimitCacheStore = {
      increment: async (key) => {
        keys.push(key)
        return 99
      },
      ttl: async () => undefined,
    }
    const result = await cacheRateLimiter(store, rule).hit('redirect:203.0.113.7')
    expect(result).toEqual({ allowed: false, retryAfterSeconds: 60 })
    expect(keys[0]?.startsWith('social_login:throttle:')).toBe(true)
    expect(keys.join()).not.toContain('203.0.113.7')
  })

  it('the in-process limiter stays bounded and keeps limiting when its table is full', async () => {
    const clock = createTestClock()
    const limiter = memoryRateLimiter(
      { maxAttempts: 1, decaySeconds: 60 },
      { now: () => clock.now(), maxEntries: 2 },
    )
    expect((await limiter.hit('a')).allowed).toBe(true)
    expect((await limiter.hit('b')).allowed).toBe(true)
    // Full: a new bucket evicts the oldest window instead of refusing everyone.
    expect((await limiter.hit('c')).allowed).toBe(true)
    expect((await limiter.hit('c')).allowed).toBe(false)
    expect((await limiter.hit('b')).allowed).toBe(false)
    // Expired windows are dropped first.
    clock.advance(61_000)
    expect((await limiter.hit('d')).allowed).toBe(true)
    expect((await limiter.hit('d')).allowed).toBe(false)
  })

  it('the default rule is 30 attempts a minute', () => {
    expect(DEFAULT_RATE_LIMIT).toEqual({ maxAttempts: 30, decaySeconds: 60 })
  })
})

describe('the handler limits every social route per client', () => {
  const limited = { config: { throttle: { maxAttempts: 2, decaySeconds: 60 } } } as const

  it('redirect: over the limit goes to the failure page with Retry-After and no cookie', async () => {
    const h = harness(limited)
    const browser = h.browser('203.0.113.7')
    await browser.start('google')
    await browser.start('google')
    const response = await browser.request('/auth/google/redirect')
    expect(response.status).toBe(303)
    expect(errorOf(response)).toBe('social_rate_limited')
    expect(Number(response.headers.get('retry-after'))).toBeGreaterThanOrEqual(1)
    expect(response.headers.getSetCookie()).toEqual([])
    expect(h.logger.records.some((r) => r.fields['code'] === 'social_rate_limited')).toBe(true)
    expect(JSON.stringify(h.logger.records)).not.toContain('203.0.113.7')
  })

  it('callback: over the limit never redeems the code and clears the flow cookie', async () => {
    const h = harness(limited)
    const browser = h.browser('203.0.113.7')
    await browser.request('/auth/google/callback?state=a&code=b')
    await browser.request('/auth/google/callback?state=a&code=b')
    const callbackUrl = h.fakes.google.consent(await browser.start('google'), USERS.google)
    const before = h.fakes.google.requests.length
    const response = await browser.request(callbackUrl)
    expect(errorOf(response)).toBe('social_rate_limited')
    expect(h.fakes.google.requests.length).toBe(before)
    expect(response.headers.getSetCookie().some((c) => /Max-Age=0/i.test(c))).toBe(true)
    expect(h.accounts.links.size).toBe(0)
  })

  it('Apple form posts count against the callback limit too', async () => {
    const h = harness(limited)
    const browser = h.browser('203.0.113.7')
    await formPost(browser, { state: 'a', code: 'b' })
    await formPost(browser, { state: 'a', code: 'b' })
    expect(errorOf(await formPost(browser, { state: 'a', code: 'b' }))).toBe('social_rate_limited')
  })

  it('separate addresses have separate limits; one IPv6 /64 is one client', async () => {
    const h = harness(limited)
    for (const ip of ['2001:db8:1:2::1', '2001:db8:1:2::2']) await h.browser(ip).start('google')
    expect(errorOf(await h.browser('2001:db8:1:2:ffff::9').request('/auth/google/redirect'))).toBe(
      'social_rate_limited',
    )
    expect((await h.browser('2001:db8:1:3::1').request('/auth/google/redirect')).status).toBe(302)
    expect((await h.browser('198.51.100.1').request('/auth/google/redirect')).status).toBe(302)
  })

  it('requests without a known address share one bucket (fail closed, never unlimited)', async () => {
    const h = harness(limited)
    await h.browser().start('google')
    await h.browser().start('github')
    expect(errorOf(await h.browser().request('/auth/microsoft/redirect'))).toBe(
      'social_rate_limited',
    )
  })

  it('a limiter that fails refuses the request as an internal error', async () => {
    const h = harness({
      limiter: {
        hit: async () => {
          throw new Error('cache down')
        },
      },
    })
    const response = await h.handler.fetch(new Request(`${APP}/auth/google/redirect`))
    expect(response.status).toBe(303)
    expect(errorOf(response)).toBe('internal_error')
  })

  it('unknown routes and wrong methods are not counted', async () => {
    let hits = 0
    const h = harness({
      limiter: {
        hit: async () => {
          hits++
          return { allowed: true, retryAfterSeconds: 0 }
        },
      },
    })
    await h.handler.fetch(new Request(`${APP}/auth/google/elsewhere`))
    await h.handler.fetch(new Request(`${APP}/auth/google/redirect`, { method: 'POST' }))
    expect(hits).toBe(0)
    await h.handler.fetch(new Request(`${APP}/auth/google/redirect`))
    expect(hits).toBe(1)
  })
})
