# jmespath

A copy of [go-jmespath](https://github.com/jmespath/go-jmespath) v0.4.0
(Apache License 2.0, Copyright 2015 James Saryerwinnie, see `LICENSE`), kept in
this repository because the MCP endpoint evaluates JMESPath expressions that
come from its callers, and the upstream interpreter has no way to bound an
evaluation: a short expression can ask for an amount of work and memory that
is exponential in its length. Upstream has had no release since 2020.

## Changes to the upstream source

- `budget.go` (new): limits on evaluation steps, allocated elements, bytes of
  built strings and nesting; a comparison and a JSON serialization that charge
  those limits; the request context is checked every few thousand steps.
- `api.go`: replaced. `Search(ctx, expression, data, limits)` is the only
  entry point; `Compile`, `MustCompile` and the unbounded `Search` are gone.
  A panic of the interpreter (upstream asserts argument types in places, for
  example in `merge`) is returned as an error.
- `interpreter.go`: every node evaluated and every element collected, copied
  or flattened is charged; `==` and `!=` use the charged comparison; an
  exhausted budget ends the evaluation even where the interpreter drops the
  errors of operands.
- `functions.go`: the arguments of a function are charged before it runs,
  and what it returns is charged as well (see the table below); `to_string`
  serializes through the budget; `contains` compares through it (and no
  longer panics on values that Go cannot compare with `==`); the size of the
  result of `join` is charged before it is built.
- `parser.go`: a limit on the depth of recursion.
- `util.go`: two helpers for `budget.go`.
- `compliance_test.go`: imports adjusted; the suite in `compliance/` is the
  upstream one and passes unchanged.
- The command, the fuzz target and the upstream unit tests are not copied.

## What every built-in function can return

Nothing here is left to the premise that a function returns no more than it
was given: the result of every function is charged after it returns (strings
by their bytes, new lists and objects by their elements), and where a result
can be much larger than the arguments it is charged before it is built.

| Function | Result | Bound |
|---|---|---|
| `abs`, `avg`, `ceil`, `floor`, `length`, `sum`, `to_number` | a number or null | constant size |
| `contains`, `starts_with`, `ends_with` | a boolean | constant size; `contains` compares through the budget |
| `type` | one of six short strings | constant size |
| `max`, `min`, `max_by`, `min_by`, `not_null` | one of the elements or arguments, not a copy | nothing new; the expression of `max_by`/`min_by` is evaluated per element, each evaluation charged |
| `to_array` | the argument itself, or a list of one | at most one new element |
| `keys`, `values` | a new list with one element per entry | entries charged as an argument, the list charged as a result |
| `map` | a new list with one element per element | each evaluation charged; the list charged as a result |
| `merge` | a new object with at most the entries of all arguments | entries charged as arguments, the object charged as a result |
| `reverse` | a new list or string of the same length | charged as an argument and as a result |
| `sort` | a new list of the same length | charged as an argument (with the factor for comparisons) and as a result |
| `sort_by` | the argument itself, reordered | nothing new; each comparison evaluates the expression, charged |
| `to_string` | the JSON text of the argument, which can be exponentially larger than the argument when it shares sub-values | serialized by `budget.marshal`, which charges every byte as it is written |
| `join` | the elements with the separator between them: up to `len(separator) × (n − 1)` bytes more than the arguments | the size is computed in 64 bits and charged before the string is built |
