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
- `functions.go`: the arguments of a function are charged before it runs;
  `to_string` serializes through the budget; `contains` compares through it
  (and no longer panics on values that Go cannot compare with `==`).
- `parser.go`: a limit on the depth of recursion.
- `util.go`: two helpers for `budget.go`.
- `compliance_test.go`: imports adjusted; the suite in `compliance/` is the
  upstream one and passes unchanged.
- The command, the fuzz target and the upstream unit tests are not copied.
