import { describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import { assertRedactionProvable, redactSecrets, settingsNamespace, unprovenSecretPaths } from '../src/index.ts'
import { MemorySettings } from './memory.ts'

const Profile = z.object({
  apiKey: z.string().role('secret'),
  apiKeyEnv: z.string().role('credential-ref'),
  baseURL: z.string(),
})

const Adapter: z<object> = z.object({
  apiKey: z.string().role('secret'),
  providers: z.dict(Profile),
  fallbacks: z.array(Profile),
  nested: z.object({
    token: z.string().role('secret'),
  }),
})

describe('redactSecrets', () => {
  it('strips secrets from object, dict, and array containers and records each position', () => {
    const { value, secrets } = redactSecrets(Adapter as z<never>, {
      apiKey: 'top-secret',
      providers: {
        openai: { apiKey: 'sk-live', apiKeyEnv: 'OPENAI_API_KEY', baseURL: 'https://x' },
        anthropic: { apiKeyEnv: 'ANTHROPIC_API_KEY' },
      },
      fallbacks: [{ apiKey: 'fb', baseURL: 'https://y' }],
      nested: {},
    })
    expect(value).toEqual({
      providers: {
        openai: { apiKeyEnv: 'OPENAI_API_KEY', baseURL: 'https://x' },
        anthropic: { apiKeyEnv: 'ANTHROPIC_API_KEY' },
      },
      fallbacks: [{ baseURL: 'https://y' }],
      nested: {},
    })
    expect(secrets).toEqual([
      { path: ['apiKey'], set: true },
      { path: ['providers', 'openai', 'apiKey'], set: true },
      { path: ['providers', 'anthropic', 'apiKey'], set: false },
      { path: ['fallbacks', '0', 'apiKey'], set: true },
      { path: ['nested', 'token'], set: false },
    ])
  })

  it('enumerates unset object-property slots without inventing containers', () => {
    const { value, secrets } = redactSecrets(Adapter as z<never>, undefined)
    expect(value).toBeUndefined()
    expect(secrets).toEqual([
      { path: ['apiKey'], set: false },
      { path: ['nested', 'token'], set: false },
    ])
  })

  it('never mutates the input and preserves keys outside the schema', () => {
    const input = Object.freeze({
      apiKey: 'frozen',
      extra: Object.freeze({ keep: true }),
    })
    const { value } = redactSecrets(Adapter as z<never>, input)
    expect(input.apiKey).toBe('frozen')
    expect(value).toEqual({ extra: { keep: true }, nested: undefined } as never)
    expect((value as { extra: unknown }).extra).toEqual({ keep: true })
  })

  it('passes malformed container values through untouched', () => {
    const { value, secrets } = redactSecrets(Adapter as z<never>, {
      providers: 'not-a-dict',
      fallbacks: 'not-an-array',
    })
    expect(value).toEqual({ providers: 'not-a-dict', fallbacks: 'not-an-array' })
    expect(secrets).toEqual([
      { path: ['apiKey'], set: false },
      { path: ['nested', 'token'], set: false },
    ])
  })

  it('treats a secret-role container as one opaque secret leaf', () => {
    const Weird = z.object({ blob: z.object({ inner: z.string() }).role('secret') })
    const { value, secrets } = redactSecrets(Weird as z<never>, { blob: { inner: 'x' } })
    expect(value).toEqual({})
    expect(secrets).toEqual([{ path: ['blob'], set: true }])
  })

  it('drops a dict entry whose entire value is the secret', () => {
    const Tokens = z.object({ tokens: z.dict(z.string().role('secret')) })
    const { value, secrets } = redactSecrets(Tokens as z<never>, { tokens: { a: 'x', b: 'y' } })
    expect(value).toEqual({ tokens: {} })
    expect(secrets).toEqual([
      { path: ['tokens', 'a'], set: true },
      { path: ['tokens', 'b'], set: true },
    ])
  })

  it('tolerates structural nodes missing their relation maps', () => {
    expect(redactSecrets({ type: 'dict' } as never, { k: 'v' })).toEqual({ value: { k: 'v' }, secrets: [] })
    expect(redactSecrets({ type: 'object' } as never, { k: 'v' })).toEqual({ value: { k: 'v' }, secrets: [] })
    expect(redactSecrets({ type: 'array' } as never, ['v'])).toEqual({ value: ['v'], secrets: [] })
  })
})

describe('assertRedactionProvable', () => {
  it('accepts a schema whose secrets sit under object, dict, and array containers', () => {
    expect(() => { assertRedactionProvable(Adapter as z<never>, 'adapter') }).not.toThrow()
  })

  it('accepts compound types that declare no secret beneath them', () => {
    const Mixed = z.object({
      mode: z.union([z.string(), z.number()]),
      pair: z.tuple([z.string(), z.number()]),
      merged: z.intersect([z.object({ a: z.string() }), z.object({ b: z.number() })]),
      stamp: z.transform(z.string(), (value: string) => value.length),
      labels: z.dict(z.string(), z.string()),
    })
    expect(() => { assertRedactionProvable(Mixed as z<never>, 'mixed') }).not.toThrow()
  })

  it('tolerates compound nodes missing their relation maps', () => {
    expect(unprovenSecretPaths({ type: 'union' } as never)).toEqual([])
    expect(unprovenSecretPaths({ type: 'transform' } as never)).toEqual([])
  })

  it('refuses a secret behind a union branch, naming the namespace and path', () => {
    const Hidden = z.object({
      auth: z.union([z.string(), z.object({ token: z.string().role('secret') })]),
    })
    expect(unprovenSecretPaths(Hidden as z<never>)).toEqual([['auth', '*', 'token']])
    expect(() => { assertRedactionProvable(Hidden as z<never>, 'adapter') }).toThrow(
      'settings: cannot prove redaction for adapter',
    )
  })

  it('refuses a secret behind an intersection member and a tuple element', () => {
    const Merged = z.object({
      a: z.intersect([z.object({}), z.object({ token: z.string().role('secret') })]),
      b: z.tuple([z.string(), z.object({ token: z.string().role('secret') })]),
    })
    expect(unprovenSecretPaths(Merged as z<never>)).toEqual([
      ['a', '*', 'token'],
      ['b', '*', 'token'],
    ])
  })

  it('refuses a secret behind a transform and a materialized lazy reference', () => {
    const Wrapped = z.object({
      a: z.transform(z.object({ token: z.string().role('secret') }), value => value),
      b: z.lazy(() => z.object({ token: z.string().role('secret') })),
    })
    ;(Wrapped as z<never>).toJSON()
    expect(unprovenSecretPaths(Wrapped as z<never>)).toEqual([
      ['a', '*', 'token'],
      ['b', '*', 'token'],
    ])
  })

  it('refuses an unmaterialized lazy reference whose inner the proof cannot analyze', () => {
    expect(() => { assertRedactionProvable(z.lazy(() => z.string()) as z<never>, 'lazy-ns') }).toThrow(
      'the redactor does not walk at *',
    )
  })

  it('refuses a schema type the proof does not recognize', () => {
    expect(unprovenSecretPaths({ type: 'exotic' } as never)).toEqual([[]])
    expect(() => { assertRedactionProvable({ type: 'exotic' } as never, 'exotic-ns') }).toThrow('<root>')
  })

  it('refuses a secret declared on a dict key schema the walker never traverses', () => {
    const Keyed = z.object({ map: z.dict(z.string(), z.string().role('secret')) })
    expect(unprovenSecretPaths(Keyed as z<never>)).toEqual([['map', '*']])
    expect(() => { assertRedactionProvable(Keyed as z<never>, 'keyed') }).toThrow(/map\.\*/)
  })
})

describe('describe() layers and redaction', () => {
  const NS = settingsNamespace('adapter')

  async function boot(doc?: Record<string, unknown>) {
    const ctx = new Context()
    await ctx.plugin(MemorySettings, doc === undefined ? undefined : { doc })
    return ctx
  }

  it('exposes detached base and user layers beside the resolved value', async () => {
    const ctx = await boot({ adapter: { baseURL: 'https://user' } })
    const base = { apiKey: 'entry-key', baseURL: 'https://base' }
    ctx.settings.register(NS, Profile, { base })
    const [descriptor] = ctx.settings.describe()
    expect(descriptor?.base).toEqual(base)
    expect(descriptor?.base).not.toBe(base)
    expect(descriptor?.user).toEqual({ baseURL: 'https://user' })
    expect(descriptor?.value).toEqual({ apiKey: 'entry-key', baseURL: 'https://user' })
    ;(descriptor?.user as Record<string, unknown>).baseURL = 'mutated'
    expect(ctx.settings.describe()[0]?.user).toEqual({ baseURL: 'https://user' })
    expect(descriptor?.secrets).toBeUndefined()
  })

  it('omits the layers when neither a base nor a user section exists', async () => {
    const ctx = await boot()
    ctx.settings.register(NS, Profile)
    const [descriptor] = ctx.settings.describe()
    expect(descriptor).not.toHaveProperty('base')
    expect(descriptor).not.toHaveProperty('user')
  })

  it('describes a section that became malformed after registration as having no user layer', async () => {
    const ctx = await boot({ adapter: { baseURL: 'https://user' } })
    const provider = ctx.get('settings') as MemorySettings
    ctx.settings.register(NS, Profile, { base: { baseURL: 'https://base' } })
    provider.pushExternal({ adapter: 5 })
    const [descriptor] = ctx.settings.describe()
    expect(descriptor).not.toHaveProperty('user')
    // The malformed publish kept the last good resolved value.
    expect(descriptor?.value).toEqual({ baseURL: 'https://user' })
  })

  it('redacts a descriptor that has neither base nor user layer', async () => {
    const ctx = await boot()
    ctx.settings.register(NS, Profile)
    const [descriptor] = ctx.settings.describe({ redactSecrets: true })
    expect(descriptor).not.toHaveProperty('base')
    expect(descriptor).not.toHaveProperty('user')
    expect(descriptor?.secrets).toEqual([{ path: ['apiKey'], set: false }])
  })

  it('redacts every layer and enumerates secret slots under redactSecrets', async () => {
    const ctx = await boot({ adapter: { apiKey: 'user-key', baseURL: 'https://user' } })
    ctx.settings.register(NS, Profile, { base: { apiKey: 'entry-key' } })
    const [descriptor] = ctx.settings.describe({ redactSecrets: true })
    expect(descriptor?.value).toEqual({ baseURL: 'https://user' })
    expect(descriptor?.base).toEqual({})
    expect(descriptor?.user).toEqual({ baseURL: 'https://user' })
    expect(descriptor?.secrets).toEqual([{ path: ['apiKey'], set: true }])
    const [verbatim] = ctx.settings.describe()
    expect(verbatim?.value).toEqual({ apiKey: 'user-key', baseURL: 'https://user' })
  })

  it('refuses the wire read of a namespace whose schema cannot prove its secrets', async () => {
    const ctx = await boot()
    const Hidden = z.object({
      auth: z.union([z.string(), z.object({ token: z.string().role('secret') })]),
    })
    ctx.settings.register(NS, Hidden, { base: { auth: { token: 'sk-live' } } })
    expect(() => ctx.settings.describe({ redactSecrets: true })).toThrow(
      'settings: cannot prove redaction for adapter',
    )
    // The owner read stays verbatim; only the wire face refuses.
    const [verbatim] = ctx.settings.describe()
    expect(verbatim?.value).toEqual({ auth: { token: 'sk-live' } })
  })
})
