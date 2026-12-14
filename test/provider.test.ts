/**
 * The provider on the framework's real kernel (`createApp`, container, hooks, error registry):
 * only public framework subpaths, exactly as an app wires it.
 */
import { randomBytes } from 'node:crypto'
import { CacheManagerToken, EncrypterToken } from '@strutvane/framework'
import {
  HTTP_HOOKS,
  type HttpRequestHookPayload,
  type LogFields,
  type Logger,
} from '@strutvane/framework/contracts'
import {
  createApp,
  defineProvider,
  ErrorRegistryToken,
  HooksToken,
  LoggerToken,
  type Provider,
} from '@strutvane/framework/core'
import { describe, expect, it } from 'vitest'
import { SocialAccountsToken } from '../src/accounts.ts'
import { createSocialLoginProvider, HOOK_NAME } from '../src/provider.ts'
import { createFakeOidcProvider, memorySocialAccounts } from '../src/testing/index.ts'

const APP_KEY = `base64:${randomBytes(32).toString('base64')}`

interface Captured {
  level: string
  msg: string
  fields: LogFields | undefined
}

function capturingLogger(out: Captured[]): Logger {
  const at = (level: string) => (msg: string, fields?: LogFields) => {
    out.push({ level, msg, fields })
  }
  const logger: Logger = {
    trace: at('trace'),
    debug: at('debug'),
    info: at('info'),
    warn: at('warn'),
    error: at('error'),
    fatal: at('fatal'),
    child: () => logger,
    isLevelEnabled: () => true,
    flush: async () => undefined,
  }
  return logger
}

function setup(
  options: {
    settings?: Record<string, unknown>
    bind?: (app: Parameters<Provider['register']>[0]) => void
    env?: Record<string, string | undefined>
    /** Extra `config/social-login.ts` settings merged over the base ones. */
    socialLogin?: Record<string, unknown>
  } = {},
) {
  const idp = createFakeOidcProvider({
    clientId: 'gid',
    clientSecret: 'gsecret', // trufflehog:ignore
    issuer: 'https://google.test',
  })
  const logs: Captured[] = []
  const accounts = memorySocialAccounts()
  const testing = defineProvider({
    name: 'test-bindings',
    register(app) {
      app.container.value(LoggerToken, capturingLogger(logs))
      if (options.bind) options.bind(app)
      else app.container.value(SocialAccountsToken, accounts)
    },
  })
  const app = createApp({
    config: {
      app: { url: 'https://app.test', key: APP_KEY, env: 'testing' },
      socialLogin: {
        registration: true,
        ...options.socialLogin,
        providers: {
          google: { clientId: 'gid', clientSecret: 'gsecret', endpoints: { ...idp.endpoints } }, // trufflehog:ignore
          github: { clientId: '', clientSecret: '' },
        },
      },
      ...options.settings,
    },
    providers: [testing, createSocialLoginProvider({ fetch: idp.fetch, env: options.env ?? {} })],
  })
  const run = async (url: string, cookie?: string, clientAddress?: string) => {
    const payload: HttpRequestHookPayload = {
      request: new Request(url, cookie === undefined ? {} : { headers: { cookie } }),
      actor: null,
      tenant: undefined,
      ...(clientAddress === undefined ? {} : { clientAddress }),
    }
    return (await app.make(HooksToken).run(HTTP_HOOKS.request, payload)) as HttpRequestHookPayload
  }
  return { app, idp, logs, accounts, run }
}

/** A cache manager whose stores record what they are asked. */
function recordingCache(defaultStore: string, storeNames: readonly string[] = [defaultStore]) {
  const added: string[] = []
  const counted: string[] = []
  const used: string[] = []
  const manager = {
    defaultStore,
    storeNames,
    store: (name?: string) => {
      used.push(name ?? defaultStore)
      return {
        add: async (key: string) => {
          added.push(key)
          return true
        },
        increment: async (key: string) => {
          counted.push(key)
          return 1
        },
        ttl: async () => undefined,
      }
    },
  }
  return { manager, added, counted, used }
}

/**
 * The error the provider's boot threw (the kernel wraps it in a ProviderError whose `cause` it is),
 * or `undefined` when the app boots.
 */
async function bootError(app: { boot(): Promise<unknown> }): Promise<unknown> {
  try {
    await app.boot()
    return undefined
  } catch (error) {
    return error instanceof Error && error.cause !== undefined ? error.cause : error
  }
}

describe('provider on the framework kernel', () => {
  it('serves a full sign-in through http.onRequest', async () => {
    const { app, idp, accounts, run } = setup()
    await app.boot()
    const start = await run('https://app.test/auth/google/redirect?return_to=/home')
    const location = start.response?.headers.get('location') ?? ''
    const cookie = (start.response?.headers.getSetCookie()[0] ?? '').split(';')[0] ?? ''
    const callback = await run(
      idp.consent(location, { sub: 's', email: 'a@b.test', emailVerified: true }),
      cookie,
    )
    expect(callback.response?.status).toBe(303)
    expect(callback.response?.headers.get('location')).toBe('/home')
    expect(accounts.links.get('google:s')).toBeDefined()
    expect(app.make(HooksToken).order(HTTP_HOOKS.request)).toEqual([HOOK_NAME])
  })

  it('passes every other request through untouched', async () => {
    const { app, run } = setup()
    await app.boot()
    expect((await run('https://app.test/api/v1/users')).response).toBeUndefined()
    expect((await run('https://app.test/auth/login')).response).toBeUndefined()
  })

  it('registers its error codes and warns about skipped providers', async () => {
    const { app, logs } = setup()
    await app.boot()
    expect(app.make(ErrorRegistryToken).get('social_state_invalid')?.status).toBe(400)
    expect(logs.some((l) => l.level === 'warn' && l.fields?.['provider'] === 'github')).toBe(true)
  })

  it('warns when nothing is bound to SocialAccountsToken, and sign-ins then fail closed', async () => {
    const { app, logs, idp, run } = setup({ bind: () => undefined })
    await app.boot()
    const warning = logs.find((l) => l.msg.includes('SocialAccountsToken'))
    expect(warning?.level).toBe('warn')
    // D-12: the warning says what to do, and that auth doesn't bind it yet.
    expect(String(warning?.fields?.['hint'])).toContain('app/providers/app.provider.ts')
    expect(String(warning?.fields?.['hint'])).toContain('@strutvane/auth does not provide')
    const start = await run('https://app.test/auth/google/redirect')
    const cookie = (start.response?.headers.getSetCookie()[0] ?? '').split(';')[0] ?? ''
    const callback = await run(
      idp.consent(start.response?.headers.get('location') ?? '', {
        sub: 's',
        email: 'a@b.test',
        emailVerified: true,
      }),
      cookie,
    )
    expect(callback.response?.headers.get('location')).toContain(
      'error=social_accounts_unavailable',
    )
  })

  it('fails the boot on a bad setting, naming it', async () => {
    const { app } = setup({ settings: { socialLogin: { reauthMinutes: 0 } } })
    await expect(app.boot()).rejects.toThrow(/reauthMinutes/)
  })

  it('fails the boot without an encrypter or a valid APP_KEY', async () => {
    const { app } = setup({ settings: { app: { url: 'https://app.test' } } })
    await expect(app.boot()).rejects.toThrow(/APP_KEY/)
  })

  it('takes APP_URL and APP_KEY from the environment when config has none', async () => {
    const { app, run } = setup({
      settings: { app: {} },
      env: { APP_URL: 'https://env.test', APP_KEY, APP_ENV: 'local' },
    })
    await app.boot()
    const start = await run('https://env.test/auth/google/redirect')
    expect(
      new URL(start.response?.headers.get('location') ?? '').searchParams.get('redirect_uri'),
    ).toBe('https://env.test/auth/google/callback')
  })

  it('uses the framework encrypter and a file cache store when they are bound', async () => {
    const purposes: string[] = []
    const cache = recordingCache('file')
    const { app, run } = setup({
      settings: { app: { url: 'https://app.test', env: 'production' } },
      bind: (a) => {
        a.container.value(SocialAccountsToken, memorySocialAccounts())
        a.container.value(EncrypterToken, {
          encryptString: (p: string, o?: { purpose?: string }) => {
            purposes.push(o?.purpose ?? '')
            return Buffer.from(p).toString('base64url')
          },
          decryptString: (p: string) => Buffer.from(p, 'base64url').toString(),
        } as never)
        a.container.value(CacheManagerToken, cache.manager as never)
      },
    })
    await app.boot()
    await run('https://app.test/auth/google/redirect', undefined, '203.0.113.7')
    expect(purposes).toEqual(['strutvane.social-login.flow:google'])
    await run('https://app.test/auth/google/callback?state=x&code=y', undefined, '203.0.113.7')
    expect(cache.added).toEqual([])
    expect(cache.counted).toHaveLength(2)
    expect(cache.counted.join()).not.toContain('203.0.113.7')
    expect(cache.used.every((name) => name === 'file')).toBe(true)
  })

  const SHARED = 'social_login_shared_cache_required'

  it.each([
    ['production', 'production'],
    ['staging', 'staging'],
    ['development', 'development'],
    ['APP_ENV unset (treated as production)', undefined],
  ])('fails the boot without a cache bound: %s', async (_label, env) => {
    const { app } = setup({
      settings: { app: { url: 'https://app.test', key: APP_KEY, ...(env ? { env } : {}) } },
    })
    const error = await bootError(app)
    expect(error).toMatchObject({ code: SHARED })
    expect(String(Reflect.get(error ?? {}, 'hint'))).toContain('CACHE_STORE=file')
  })

  it.each([
    ['the built-in memory store', 'memory', undefined, undefined],
    [
      'a store configured with the memory driver',
      'main',
      { main: { driver: 'memory' } },
      undefined,
    ],
    ['cacheStore naming a memory store', 'file', { mem: { driver: 'memory' } }, 'mem'],
  ])('fails the boot in production on %s', async (_label, defaultStore, stores, cacheStore) => {
    const cache = recordingCache(defaultStore, [defaultStore, 'mem'])
    const { app } = setup({
      settings: {
        app: { url: 'https://app.test', key: APP_KEY, env: 'production' },
        ...(stores ? { cache: { default: defaultStore, stores } } : {}),
      },
      ...(cacheStore ? { socialLogin: { cacheStore } } : {}),
      bind: (a) => {
        a.container.value(SocialAccountsToken, memorySocialAccounts())
        a.container.value(CacheManagerToken, cache.manager as never)
      },
    })
    expect(await bootError(app)).toMatchObject({ code: SHARED })
  })

  it('cacheStore picks a named store (production on file while the default is memory)', async () => {
    const cache = recordingCache('memory', ['memory', 'file'])
    const { app, run } = setup({
      settings: { app: { url: 'https://app.test', key: APP_KEY, env: 'production' } },
      socialLogin: { cacheStore: 'file' },
      bind: (a) => {
        a.container.value(SocialAccountsToken, memorySocialAccounts())
        a.container.value(CacheManagerToken, cache.manager as never)
      },
    })
    await app.boot()
    await run('https://app.test/auth/google/redirect', undefined, '203.0.113.7')
    expect(cache.used).toEqual(['file'])
    expect(cache.counted).toHaveLength(1)
  })

  it('fails the boot when cacheStore names a store the cache does not have', async () => {
    const cache = recordingCache('file')
    const { app } = setup({
      socialLogin: { cacheStore: 'redis' },
      bind: (a) => {
        a.container.value(SocialAccountsToken, memorySocialAccounts())
        a.container.value(CacheManagerToken, cache.manager as never)
      },
    })
    expect(await bootError(app)).toMatchObject({ code: 'social_login_cache_store_unknown' })
  })

  it.each(['local', 'testing'])('%s runs on process memory without a cache', async (env) => {
    const { app, run } = setup({
      settings: { app: { url: 'https://app.test', key: APP_KEY, env } },
    })
    await app.boot()
    expect((await run('https://app.test/auth/google/redirect')).response?.status).toBe(302)
  })

  it('testing may use a memory cache store', async () => {
    const cache = recordingCache('memory')
    const { app } = setup({
      bind: (a) => {
        a.container.value(SocialAccountsToken, memorySocialAccounts())
        a.container.value(CacheManagerToken, cache.manager as never)
      },
    })
    await app.boot()
    expect(cache.used).toEqual(['memory'])
  })

  it('limits attempts per clientAddress from the http.onRequest payload', async () => {
    const { app, run } = setup({ socialLogin: { throttle: { maxAttempts: 1 } } })
    await app.boot()
    const url = 'https://app.test/auth/google/redirect'
    expect((await run(url, undefined, '203.0.113.7')).response?.status).toBe(302)
    const second = await run(url, undefined, '203.0.113.7')
    expect(second.response?.headers.get('location')).toContain('error=social_rate_limited')
    expect(second.response?.headers.get('retry-after')).not.toBeNull()
    expect((await run(url, undefined, '198.51.100.1')).response?.status).toBe(302)
  })

  it('enabled: false registers no hook', async () => {
    const { app } = setup({ settings: { socialLogin: { enabled: false } } })
    await app.boot()
    expect(app.make(HooksToken).order(HTTP_HOOKS.request)).toEqual([])
  })

  it('the default export is a ready provider', async () => {
    const mod = await import('../src/provider.ts')
    expect(mod.default.name).toBe('@strutvane/social-login')
  })
})
