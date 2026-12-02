/**
 * Per-client limits for the social sign-in routes. `GET {path}/{provider}/redirect` sets a cookie
 * and sends the browser to the provider, and the callback redeems a code at the provider's token
 * endpoint and calls the account store: both cost real work per request, so each client address
 * gets a fixed window of attempts per route kind.
 *
 * Buckets: an IPv4 address counts on its own; an IPv6 address counts per `/64`, because one
 * customer normally holds a whole `/64` and could otherwise rotate through 2^64 addresses. A request
 * whose address the server does not know shares one `unknown` bucket: fail closed (the framework's
 * `clientAddress` contract), never skip the limit.
 *
 * Two implementations, chosen by the provider exactly like the replay guard:
 * - {@link cacheRateLimiter} over a framework cache store (`increment` is atomic within a store, so
 *   the count is shared by every process using that store);
 * - {@link memoryRateLimiter}: one process only, for `local` and `testing`.
 *
 * Only a SHA-256 of the bucket is used as the key, so addresses are never stored as written.
 *
 * Why not the framework's `throttle` middleware: these routes are answered from the
 * `http.onRequest` hook, before routing, so route middleware never runs for them. The counting uses
 * the framework's cache store, and the `/64` rule is the one the framework's limiter and
 * `@strutvane/auth` (`src/http/client-ip.ts`, `rateLimitSubject`) use.
 *
 * @module
 */
import { isIP } from 'node:net'
import { sha256Base64url } from '../crypto/encoding.ts'

/** One fixed window: at most `maxAttempts` per `decaySeconds`. */
export interface RateLimitRule {
  readonly maxAttempts: number
  readonly decaySeconds: number
}

/** The outcome of one attempt. */
export interface RateLimitResult {
  readonly allowed: boolean
  /** Seconds until the window resets (for `Retry-After`); `0` when allowed. */
  readonly retryAfterSeconds: number
}

/** Counts attempts per bucket. */
export interface RateLimiter {
  /** Count one attempt for `bucket` and say whether it is within the rule. */
  hit(bucket: string): Promise<RateLimitResult>
}

/** The cache store methods {@link cacheRateLimiter} needs (the framework's `CacheStore` fits). */
export interface RateLimitCacheStore {
  increment(key: string, by?: number, ttlSeconds?: number): Promise<number>
  ttl(key: string): Promise<number | undefined>
}

const PREFIX = 'social_login:throttle:'

/** The default rule: 30 attempts per minute, per route kind and client bucket. */
export const DEFAULT_RATE_LIMIT: RateLimitRule = Object.freeze({
  maxAttempts: 30,
  decaySeconds: 60,
})

/**
 * Normalise an address: brackets and a zone id removed, `::ffff:1.2.3.4` turned into `1.2.3.4`,
 * lower-cased; `undefined` when it is not an IP address.
 */
function normalizeIp(value: string): string | undefined {
  let v = value.trim()
  if (v.startsWith('[') && v.endsWith(']')) v = v.slice(1, -1)
  const zone = v.indexOf('%')
  if (zone >= 0) v = v.slice(0, zone)
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(v)
  if (mapped?.[1] !== undefined) v = mapped[1]
  return isIP(v) === 0 ? undefined : v.toLowerCase()
}

/** Expand a valid IPv6 address into its eight 16-bit groups. */
function ipv6Groups(ip: string): number[] {
  let text = ip
  // An embedded IPv4 tail (`64:ff9b::192.0.2.1`) becomes two hex groups.
  const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)
  if (v4) {
    const [a = 0, b = 0, c = 0, d = 0] = v4.slice(1).map(Number)
    text = `${text.slice(0, v4.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`
  }
  const [head = '', tail] = text.split('::')
  const left = head.length > 0 ? head.split(':') : []
  const right = tail !== undefined && tail.length > 0 ? tail.split(':') : []
  const fill = tail === undefined ? 0 : 8 - left.length - right.length
  return [...left, ...Array<string>(fill).fill('0'), ...right].map((g) => Number.parseInt(g, 16))
}

/**
 * The bucket a client address counts in: the IPv4 address itself, the IPv6 `/64` prefix, or
 * `unknown` when the address is missing or not an IP (one shared bucket: fail closed).
 *
 * @example
 * rateLimitBucket('2001:db8:1:2:aaaa::1') // '2001:db8:1:2::/64'
 * rateLimitBucket(undefined) // 'unknown'
 */
export function rateLimitBucket(address: string | undefined): string {
  const ip = address === undefined ? undefined : normalizeIp(address)
  if (ip === undefined) return 'unknown'
  if (isIP(ip) === 4) return ip
  const prefix = ipv6Groups(ip)
    .slice(0, 4)
    .map((g) => g.toString(16))
    .join(':')
  return `${prefix}::/64`
}

/**
 * A limiter on a framework cache store (fixed windows: the first attempt starts the window).
 *
 * @example
 * const limiter = cacheRateLimiter(app.make(CacheManagerToken).store(), DEFAULT_RATE_LIMIT)
 */
export function cacheRateLimiter(store: RateLimitCacheStore, rule: RateLimitRule): RateLimiter {
  return {
    async hit(bucket) {
      const key = PREFIX + sha256Base64url(bucket)
      const count = await store.increment(key, 1, rule.decaySeconds)
      if (count <= rule.maxAttempts) return { allowed: true, retryAfterSeconds: 0 }
      const left = await store.ttl(key)
      return {
        allowed: false,
        retryAfterSeconds:
          left === undefined ? rule.decaySeconds : Math.max(1, Math.min(rule.decaySeconds, left)),
      }
    },
  }
}

/**
 * An in-process limiter for `local` and `testing` (production requires a cache store, see the
 * provider). Bounded: when full, expired windows go first, then the oldest window. Forgetting a
 * window only gives that one bucket a fresh start; refusing everyone instead would turn a full
 * table into an outage.
 *
 * @example
 * const limiter = memoryRateLimiter(DEFAULT_RATE_LIMIT, { now: Date.now })
 */
export function memoryRateLimiter(
  rule: RateLimitRule,
  options: { readonly now?: () => number; readonly maxEntries?: number } = {},
): RateLimiter {
  const now = options.now ?? Date.now
  const max = options.maxEntries ?? 10_000
  const windows = new Map<string, { count: number; resetAt: number }>()
  return {
    async hit(bucket) {
      const at = now()
      const key = sha256Base64url(bucket)
      let window = windows.get(key)
      if (window === undefined || window.resetAt <= at) {
        windows.delete(key)
        if (windows.size >= max) {
          for (const [k, w] of windows) if (w.resetAt <= at) windows.delete(k)
          const oldest = windows.keys().next()
          if (windows.size >= max && oldest.done !== true) windows.delete(oldest.value)
        }
        window = { count: 0, resetAt: at + rule.decaySeconds * 1000 }
        windows.set(key, window)
      }
      window.count += 1
      if (window.count <= rule.maxAttempts) return { allowed: true, retryAfterSeconds: 0 }
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((window.resetAt - at) / 1000)),
      }
    },
  }
}
