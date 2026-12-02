/**
 * Which cache store keeps single-use `state` and the attempt counters, and the boot-time rule that
 * production never runs on process memory.
 *
 * Why the rule: an in-process table is not shared between processes or servers (a captured
 * callback could be replayed on another worker, and each worker counts attempts on its own), is
 * forgotten on restart, and the replay table refuses every sign-in once it is full. That is fine on
 * a developer's machine and in tests, and nowhere else. So outside `APP_ENV=local|testing` the boot
 * stops with a coded error and a hint unless a cache store is bound and it is not a `memory` one.
 *
 * What counts as `memory`: a store whose `config/cache.ts` entry says `driver: 'memory'`, or the
 * framework's built-in `memory` store when no entry describes it. Any other driver (`file` on one
 * server, or a shared store a package such as `@strutvane/redis` provides) is accepted.
 *
 * @module
 */
import { BootError, type CacheManager, type CacheStore } from '@strutvane/framework'

/** The environments where process memory is acceptable. */
const MEMORY_OK: ReadonlySet<string> = new Set(['local', 'testing'])

/** Error code: a shared cache store is required outside local and testing. */
export const SHARED_CACHE_REQUIRED = 'social_login_shared_cache_required'
/** Error code: `cacheStore` names a store the cache does not have. */
export const CACHE_STORE_UNKNOWN = 'social_login_cache_store_unknown'

const HINT =
  'Set CACHE_STORE=file in .env (one server) or use a shared store such as @strutvane/redis (several servers); to keep the default store for other things, name the store in config/social-login.ts `cacheStore`.'

/** Is process memory acceptable for flow state in this environment? */
export function memoryAllowed(appEnv: string): boolean {
  return MEMORY_OK.has(appEnv)
}

/**
 * The driver of the store called `name`, as far as the `cache` config tells; `undefined` when
 * nothing describes it.
 *
 * @example
 * cacheDriverOf({ stores: { file: { driver: 'file' } } }, 'file') // 'file'
 */
export function cacheDriverOf(cacheSettings: unknown, name: string): string | undefined {
  if (typeof cacheSettings === 'object' && cacheSettings !== null) {
    const stores: unknown = Reflect.get(cacheSettings, 'stores')
    if (typeof stores === 'object' && stores !== null && Object.hasOwn(stores, name)) {
      const entry: unknown = Reflect.get(stores, name)
      const driver: unknown =
        typeof entry === 'object' && entry !== null ? Reflect.get(entry, 'driver') : undefined
      if (typeof driver === 'string') return driver
    }
  }
  // The framework's built-in store names (its defaults when `config/cache.ts` lists none).
  if (name === 'memory' || name === 'file') return name
  return undefined
}

/** What {@link selectFlowStore} needs. */
export interface FlowStoreOptions {
  /** The bound cache manager, if any. */
  readonly manager: CacheManager | undefined
  /** The app's `cache` config tree (for the store's driver). */
  readonly cacheSettings: unknown
  /** `config/social-login.ts` `cacheStore`, or `undefined` for the default store. */
  readonly storeName: string | undefined
  /** `APP_ENV`. */
  readonly appEnv: string
}

/**
 * The cache store for flow state, or `undefined` when process memory should be used (allowed only
 * in `local` and `testing`). Throws a {@link BootError} with a lowercase code and a hint when the
 * environment needs a shared store and none is available.
 *
 * @example
 * const store = selectFlowStore({ manager, cacheSettings: app.config('cache'), storeName: undefined, appEnv: 'production' })
 */
export function selectFlowStore(options: FlowStoreOptions): CacheStore | undefined {
  const { manager, storeName, appEnv } = options
  const required = !memoryAllowed(appEnv)
  if (manager === undefined) {
    if (!required) return undefined
    throw new BootError(
      SHARED_CACHE_REQUIRED,
      `Social sign-in needs a cache store when APP_ENV is "${appEnv}", and no cache is bound: single-use sign-in state and attempt limits cannot live in one process's memory outside local and testing.`,
      HINT,
    )
  }
  const name = storeName ?? manager.defaultStore
  if (storeName !== undefined && !manager.storeNames.includes(storeName))
    throw new BootError(
      CACHE_STORE_UNKNOWN,
      `config/social-login.ts cacheStore names "${storeName}", which is not a store in config/cache.ts (${manager.storeNames.join(', ') || 'none'}).`,
      'Use one of the configured store names, or remove cacheStore to use the default store.',
    )
  if (required && cacheDriverOf(options.cacheSettings, name) === 'memory')
    throw new BootError(
      SHARED_CACHE_REQUIRED,
      `Social sign-in needs a shared cache store when APP_ENV is "${appEnv}", but the store "${name}" is a memory store: single-use sign-in state and attempt limits would be per process and lost on restart.`,
      HINT,
    )
  return manager.store(name)
}
