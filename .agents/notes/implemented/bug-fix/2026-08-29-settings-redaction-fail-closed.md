# Agent Note: Settings redaction proves itself or refuses the wire read

Status: implemented

English | [中文](2026-08-29-settings-redaction-fail-closed.zh.md)

## Problem

`redactSecrets` walked only `object`, `dict`, and `array` containers, so a `role('secret')` field reachable only through a union branch, an intersection member, a tuple element, a transform, a lazy reference, or a `dict` key schema rode a redacted descriptor verbatim with an empty `secrets` list — the wire face reported success while leaking the secret. Nothing rejected such a schema; the package README had to warn authors never to model a secret that way, and the config-plane note deferred the answer to a hypothetical fail-closed `describeForWire()`.

## Decision

`describe` under `redactSecrets` now proves each namespace's schema before redacting it. `unprovenSecretPaths` walks the schema's own relations (`dict` properties, `list` branches, `inner` elements) and returns the paths of secret positions reachable only through containers the value walker does not traverse, with `*` marking positions whose keys or indexes exist only on a value; `assertRedactionProvable` throws, naming the namespace and the offending paths, when that list is non-empty. A type outside the vendored schemastery vocabulary is refused rather than analyzed, because its children cannot be enumerated. Compound types without secrets beneath them stay legal, so existing namespaces with unions or transforms and no secret-role fields are unaffected; the one live schema that declares a secret (`web-search-deepseek`) declares it on a plain object property and still describes. Owner reads without `redactSecrets` keep returning verbatim values.

The gate lives in `describe` itself rather than a separate `describeForWire()` entry point: every wire face is already required to pass `redactSecrets: true`, so refusing there covers all of them without a second method to route around, and an unprovable schema stays impossible to serve by forgetting the new entry point.

## Alternatives considered

**Refuse at `register()`.** Rejected because registration does not know whether a namespace is wire-exposed; a non-wire namespace may legitimately keep a secret behind a union, and refusing there would over-reject.

**Drop the whole value at an untraversed container during the value walk.** Rejected because it silently discards benign union data at read time and still cannot answer for types whose children it cannot enumerate.

**Extend the walker to traverse unions and transforms.** Rejected because a value matches one union branch while the schema declares all of them, so traversal would invent secret positions that no value holds and would re-derive transform outputs outside their owning code.

## Consequences

A wire read either proves its redaction or fails loud with the namespace and path; the silent-leak class is closed. The remaining redaction gaps are unchanged and still recorded in the package README: the serialized schema envelope carries a secret field's `.default(...)`, and wire rejection messages may quote schema text. New schemastery types require extending the proof's type vocabulary in the same change.
