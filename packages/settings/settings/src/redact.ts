/**
 * Structural secret redaction for settings values. `role('secret')` fields are
 * removed from a value before it crosses a wire boundary; a sidecar records
 * each schema-declared secret position and whether it currently holds a value,
 * so a configuration surface can render a write-only input without ever
 * receiving the secret itself. {@link assertRedactionProvable} refuses a
 * schema whose secrets are not reachable through the walked containers, so a
 * wire read either proves its redaction or fails loud.
 * @module @deepseek-ai/dsh-settings/redact
 */

import type z from '@deepseek-ai/schemastery'

/**
 * Minimal structural view of a live schemastery node. Only the relations the
 * redactor walks are named; everything else on the instance is ignored.
 */
interface SchemaNode {
  type?: string
  meta?: { role?: unknown }
  /** `object` properties, keyed by property name. */
  dict?: Record<string, SchemaNode>
  /** `dict`/`array` element schema, `transform`/`lazy` wrapped schema. */
  inner?: SchemaNode
  /** `union`/`intersect`/`tuple` branch schemas. */
  list?: SchemaNode[]
  /** `dict` key schema; the walker never traverses it. */
  sKey?: SchemaNode
}

/** One schema-declared secret position inside a redacted value. */
export interface RedactedSecret {
  /** Path from the section root to the removed field (concrete dict keys and array indexes included). */
  path: string[]
  /** Whether the field held a value before redaction. */
  set: boolean
}

/** A value with every `role('secret')` field removed, plus the removal record. */
export interface RedactedValue {
  /** Detached copy of the input with secret fields absent. */
  value: unknown
  /**
   * Every reachable secret position: object properties always (even unset, so
   * a form knows the slot exists), dict entries and array items only where the
   * value has them.
   */
  secrets: RedactedSecret[]
}

/**
 * Schemastery types whose children the proof enumerates but the walker does
 * not traverse, so any secret beneath one is unreachable by redaction. The
 * set mirrors the vendored schemastery vocabulary (`union`, `intersect`, and
 * `tuple` branch through `list`; `transform` and `lazy` wrap an `inner`).
 */
const COMPOUND_TYPES = new Set(['union', 'intersect', 'tuple', 'transform', 'lazy'])

/**
 * Schemastery leaf types that carry no child schemas, so a schema-declared
 * secret can only sit at the node itself, where the role check already
 * answers. Anything outside this set, the traversed set, and the compound set
 * is an unrecognized type the proof refuses rather than guesses about.
 */
const LEAF_TYPES = new Set(['string', 'number', 'boolean', 'const', 'any', 'never', 'is', 'bitset', 'function'])

/** Segment marking a schema position whose concrete keys or indexes only exist on a value. */
const ANY_POSITION = '*'

function collectUnprovenSecrets(node: SchemaNode | undefined, path: string[], proven: boolean): string[][] {
  if (node === undefined) return []
  if (node.meta?.role === 'secret') return proven ? [] : [path]
  const type = node.type
  if (type === 'object') {
    return Object.entries(node.dict ?? {})
      .flatMap(([key, child]) => collectUnprovenSecrets(child, [...path, key], proven))
  }
  if (type === 'dict') {
    return [
      ...collectUnprovenSecrets(node.sKey, [...path, ANY_POSITION], false),
      ...collectUnprovenSecrets(node.inner, [...path, ANY_POSITION], proven),
    ]
  }
  if (type === 'array') return collectUnprovenSecrets(node.inner, [...path, ANY_POSITION], proven)
  if (COMPOUND_TYPES.has(type ?? '')) {
    const children: (SchemaNode | undefined)[] = [...(node.list ?? [])]
    if (type === 'transform' || type === 'lazy') children.push(node.inner)
    return children.flatMap(child => collectUnprovenSecrets(child, [...path, ANY_POSITION], false))
  }
  if (LEAF_TYPES.has(type ?? '')) return []
  // An unrecognized type cannot have its children enumerated, so the proof
  // can neither locate nor clear a secret beneath it: refuse the node itself.
  return [path]
}

/**
 * Paths of `role('secret')` positions that redaction cannot prove it strips:
 * each is reachable only through a container the walker does not traverse
 * (`union`, `intersect`, `tuple`, `transform`, `lazy`, a `dict` key schema),
 * or sits beneath a type the proof does not recognize. Paths use concrete
 * object-property keys and `*` for positions whose keys or indexes exist only
 * on a value. An empty result proves the walker removes every declared secret.
 * @param schema - live schemastery schema describing a settings value.
 * @returns the unproven secret paths, in schema order.
 */
export function unprovenSecretPaths(schema: z<never>): string[][] {
  return collectUnprovenSecrets(schema, [], true)
}

/**
 * Refuse a schema whose secrets redaction cannot prove it strips. The walker
 * follows `object`, `dict`, and `array` containers only, so a secret declared
 * behind a union branch, an intersection member, a tuple element, a transform,
 * a lazy reference, or a `dict` key schema would ride a redacted value
 * verbatim; an unrecognized type hides the answer entirely. Wire surfaces run
 * this before redacting, so such a schema fails loud here instead of leaking.
 * @param schema - live schemastery schema about to be redacted.
 * @param ns - the settings namespace the schema serves, for the error message.
 * @throws when any declared secret is not reachable through a walked container.
 */
export function assertRedactionProvable(schema: z<never>, ns: string): void {
  const unproven = unprovenSecretPaths(schema)
  if (unproven.length === 0) return
  const rendered = unproven.map(path => path.length === 0 ? '<root>' : path.join('.')).join(', ')
  throw new Error(
    `settings: cannot prove redaction for ${ns} — role('secret') is reachable only through containers`
    + ` the redactor does not walk at ${rendered}; redeclare the secret under an object property,`
    + ' a dict value, or an array element',
  )
}

/** Whether a value is a plain data object the walker may recurse into. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function walk(node: SchemaNode | undefined, value: unknown, path: string[], secrets: RedactedSecret[]): unknown {
  if (node === undefined) return value
  if (node.meta?.role === 'secret') {
    secrets.push({ path, set: value !== undefined })
    return undefined
  }
  switch (node.type) {
    case 'object': {
      const properties = node.dict ?? {}
      const source = isRecord(value) ? value : undefined
      const rebuilt: Record<string, unknown> = {}
      if (source !== undefined) {
        for (const [key, entry] of Object.entries(source)) {
          if (key in properties) continue
          rebuilt[key] = entry
        }
      }
      for (const [key, child] of Object.entries(properties)) {
        const stripped = walk(child, source?.[key], [...path, key], secrets)
        if (stripped !== undefined) rebuilt[key] = stripped
      }
      return source === undefined && Object.keys(rebuilt).length === 0 ? value : rebuilt
    }
    case 'dict': {
      if (!isRecord(value)) return value
      const rebuilt: Record<string, unknown> = {}
      for (const [key, entry] of Object.entries(value)) {
        const stripped = walk(node.inner, entry, [...path, key], secrets)
        if (stripped !== undefined) rebuilt[key] = stripped
      }
      return rebuilt
    }
    case 'array': {
      if (!Array.isArray(value)) return value
      return value.map((entry, index) => walk(node.inner, entry, [...path, String(index)], secrets))
    }
    default:
      // assertRedactionProvable refuses schemas whose secrets hide behind this
      // branch before redaction runs; what reaches it unrefused is a leaf or
      // an unrecognized type whose subtree a caller redacted directly, without
      // the wire gate.
      return value
  }
}

/**
 * Remove every `role('secret')` field a schema declares from a value. The
 * walker follows `object`, `dict`, and `array` containers; a secret must be
 * declared directly on a field reachable through those containers (a secret
 * buried inside a union branch or transform is not reachable and must not be
 * modeled that way — {@link assertRedactionProvable} refuses such schemas at
 * the wire face). The input is never mutated.
 * @param schema - live schemastery schema describing the value.
 * @param value - the value to strip; `undefined` yields an empty record with
 *   object-property secret slots still enumerated.
 * @returns the stripped detached value and the ordered secret positions.
 */
export function redactSecrets(schema: z<never>, value: unknown): RedactedValue {
  const secrets: RedactedSecret[] = []
  const stripped = walk(schema, value, [], secrets)
  return { value: stripped, secrets }
}
