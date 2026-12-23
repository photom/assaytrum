# ADR 0112: Each context owns its trace codes and a table of their English texts, and the English renderer sits in the application layer

- Status: Accepted
- Date: 2026-12-23
- Supersedes: ADR 0061
- Affects: the `trace` module, the application module `render`, the modules that record trace steps, [Modules](../reference/design/modules.md), and [Trace codes](../reference/trace-codes.md)

## Context

Each trace step carries a code, and a person reads text rendered from the code and its parameters (TRC-011). [Trace codes](../reference/trace-codes.md) lists every code with its English text ([ADR 0034](0034-trace-step-codes-are-strings-listed-in-a-reference-page.md)). The first part of a code names its area: `trace`, `spf`, `dkim`, `dkim2`, `dmarc`, `dns`, `header` or `body`.

The public method `Event::render_english` renders any event, including one read back from trace bytes, so it needs the English text of every code. `Event` belongs to the `trace` module in the kernel, and the kernel uses no layer above it ([ADR 0059](0059-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers.md)).

One text per code isn't enough. `dkim.tags`, for example, needs a text for a tag list that parses, another for a list that doesn't, and a third for a tag whose value breaks a rule. The outcome of the step and the parameters it has tell which one to show.

## Options considered

For the place of the codes and the texts:

- (a) Each context declares its own codes and their English texts, and the renderer sits in the application layer, which knows every context.
- (b) One table of all codes and English texts in the `trace` module.

For the form of the texts:

- (c) Each context gives a table. A row holds a code, conditions and a text, and one function in `render` applies the rows of every context.
- (d) Each context gives a function that builds the text of an event of its codes.

## Decision

Options (a) and (c).

| Area | Module that owns its codes |
|---|---|
| `trace` | `trace` |
| `spf` | `spf` |
| `dkim` | `dkim` |
| `dkim2` | `dkim2` |
| `dmarc` | `dmarc` |
| `dns` | `dns` |
| `header` | `header` |
| `body` | `canonical` |

- Each module in the table declares its codes as a crate-private enum with the text of each code. The enum is visible only inside the module's own tree, so no other module can record its codes.
- The kernel declares a crate-private trait, `Code`, that gives the text of a code. Each enum implements it, and the recorder takes any value that implements it, so the kernel depends on no context.
- Each module in the table also gives the crate a table with the English texts of its codes. A row holds a code, conditions and a text. A condition asks for an outcome, or for the value of a parameter that is a keyword or a boolean. A name in braces in the text stands for a parameter or for the outcome.
- A row applies to an event that meets its conditions and has every parameter that its text names.
- The text of an event is the first row of its code that applies. After it come the rows that apply and start with a space, in the order of the table.
- An event for which no row applies gives its code, its outcome and its parameters.
- The application module `render` holds the `impl Event` block with `render_english`, a public method of `Event`. It picks the table from the first part of the code.

Option (b) needs an edit to the kernel for each new code of any context, and lets any module record any code. Option (d) leaves the texts and their conditions inside code, where a test can't list them to compare them with the page.

## Consequences

Positive:
- A change to one specification adds or changes codes and their texts in one module.
- A context can't record another context's codes by mistake.
- The kernel stays free of the contexts.
- A unit test compares each text and its conditions with Trace codes.

Negative:
- A new area means a new line in `render`.
- The codes and their texts live in eight modules, and the reference page lists them in one place.
- A text that needs another kind of condition, such as a comparison of two counts, needs a change to the function that applies the rows.

## References

- [ADR 0031](0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md), the trace written by the deciding code
- [ADR 0034](0034-trace-step-codes-are-strings-listed-in-a-reference-page.md), codes as strings in a reference page
- [ADR 0059](0059-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers.md), the layers and contexts
- [ADR 0111](0111-each-area-lists-the-parameter-types-of-its-trace-codes-and-event-parse-sits-in-the-application-layer.md), the types of the parameters
- [Trace codes](../reference/trace-codes.md)
