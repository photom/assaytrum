# ADR 0111: Each area lists the parameter types of its trace codes, and `Event::parse` sits in the application layer

- Status: Accepted
- Date: 2026-12-23
- Affects: `Event::parse`, `Value`, the modules that own trace codes, a new application module `event`, and [Modules](../reference/design/modules.md)

## Context

`Event::parse` reads one record of a trace and gives each parameter as a `Value`, whose variants are the types of [Trace format](../reference/trace-format.md#values). The JSON of a record doesn't always tell the type. A number, a keyword, a hash and an address are all JSON strings, a position and a list of counts are both JSON arrays, and an event names only its code. The entry of the code in [Trace codes](../reference/trace-codes.md) gives the types.

`Event` belongs to the `trace` module in the kernel. [ADR 0061](0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md) has each area own its codes, and the kernel uses no layer above it.

## Options considered

- (a) Each area lists the parameters of its codes with their types, and `Event::parse` sits in the application layer, which knows every area.
- (b) One table of every parameter in the `trace` module.
- (c) `Value` has one variant for each JSON type, and the caller looks up what a string means.
- (d) A new major version of the trace format writes the type next to each value.

## Decision

Option (a).

- Each module that owns an area gives the crate a table with one entry for each of its codes: the code, and its parameters with their types in the order the event holds them.
- The application module `event` holds the `impl Event` block with `Event::parse`. It picks the table from the first part of the code. A caller sees no difference, because the method stays on `Event`.
- A parameter in the table must have the JSON form of its type. An event that breaks this isn't an event of major version 1, since changing a type needs a new major version, so `Event::parse` refuses it.
- A parameter that no table holds comes back as `Value::Unknown` with its JSON text. This happens with a trace from a later minor version, and with the `dkim2` codes in a build without the feature `unstable-dkim2`.

Option (b) needs an edit to the kernel for each new code of any area, the same reason that ADR 0061 gives against one table of texts. Option (c) moves the lookup in Trace codes to each caller, and a caller that renders a hash as a keyword gets no error. Option (d) breaks every reader of the format to save this library a table.

## Consequences

Positive:
- A caller gets typed values from any trace that this version of the library can write.
- A change to one specification changes the codes, their types and their texts in one module.

Negative:
- The types are written twice, in the tables and in Trace codes. A test compares the two.
- A trace with DKIM2 steps reads differently in a build without `unstable-dkim2`.

## References

- [ADR 0033](0033-trace-events-are-i-json-texts-in-a-json-text-sequence.md), the format and its versions
- [ADR 0034](0034-trace-step-codes-are-strings-listed-in-a-reference-page.md), codes as strings in a reference page
- [ADR 0061](0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md), the owners of the codes
- [Trace format: Values](../reference/trace-format.md#values)
- [Trace codes](../reference/trace-codes.md)
