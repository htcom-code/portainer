# jmespath

A copy of [go-jmespath](https://github.com/jmespath/go-jmespath) v0.4.0
(Apache License 2.0, Copyright 2015 James Saryerwinnie, see `LICENSE`), kept in
this repository because the MCP endpoint evaluates JMESPath expressions that
come from its callers, and the upstream interpreter has no way to bound an
evaluation: a short expression can ask for an amount of work and memory that
is exponential in its length. Upstream has had no release since 2020.

## Changes to the upstream source

- `subset.go` (new): the part of the language that `Search` accepts, checked
  on the parsed expression before anything is evaluated (next section).
- `budget.go` (new): limits on evaluation steps, on memory allocated (lists,
  objects and strings in one total) and on nesting; a comparison and a JSON serialization that charge
  those limits; the request context is checked every few thousand steps.
- `api.go`: replaced. `Search(ctx, expression, data, limits)` accepts the
  subset below, `SearchAll` the whole language; both are bounded by `limits`.
  `Compile`, `MustCompile` and the unbounded `Search` are gone.
  A panic of the interpreter (upstream asserts argument types in places, for
  example in `merge`) is returned as an error. With `SearchAll` the limits
  are all that bounds the work: an expression may use them up.
- `interpreter.go`: every node evaluated and every element collected, copied
  or flattened is charged; `==` and `!=` use the charged comparison; an
  exhausted budget ends the evaluation even where the interpreter drops the
  errors of operands.
- `functions.go`: the arguments of a function are charged before it runs,
  and what it returns is charged as well (see the table below); `to_string`
  serializes through the budget; `contains` compares through it (and no
  longer panics on values that Go cannot compare with `==`); the size of the
  result of `join` is charged before it is built; `sort_by` sorts a copy
  instead of the list of the document; type errors name the type of the
  argument and no longer print its value.
- `parser.go`: a limit on the depth of recursion.
- `util.go`: two helpers for `budget.go`.
- `compliance_test.go`: imports adjusted; the suite in `compliance/` is the
  upstream one and passes unchanged.
- The command, the fuzz target and the upstream unit tests are not copied.

## The accepted subset, and why it is linear

`Search` evaluates an expression only if work and result are linear in the
document by construction. Limits on the general language were tried first and
bypassed three times: by chains of multi-selects, by projections over literal
arrays, and by `join`. `checkSubset` walks the parsed expression with an allow
list of node types and functions; anything else is a `SubsetError`.

"Linear" below means: at most a constant times the size of the value the node
is applied to, per occurrence of the node in the expression. An expression of
length L on a document of size S therefore costs at most c·L·S. A test checks
this for random accepted expressions, on documents of three sizes.

| Construct | Why it is linear |
|---|---|
| field `a`, index `[0]`, current node `@` | picks one existing value; nothing is copied |
| slice `[a:b:c]` | copies at most the list it is taken from |
| wildcard `[*]`, `.*` and flatten `[]` | visit each element of one list or object once; the right-hand side is applied to each element, and the elements together are no larger than the list |
| filter `[?cond]` | evaluates the condition once per element, on that element only; there is no way to refer to the document root from inside, so no cross product |
| comparison, `&&`, `||`, `!` | compare or pick their operands; equality walks both operands once |
| pipe `a \| b`, sub-expression `a.b` | apply one after the other; the result of each is bounded by the rules for it |
| string, number, boolean and null literals | constant size. Array and object literals are refused: they would give the expression data of its own to iterate over, independent of the document |
| multi-select list `[a, b]` and hash `{k: a}` | refer to their input once per element written. **Not accepted on a value that a multi-select already produced** (through a pipe, a sub-expression, a projection, an index or a function): there the factors would multiply, `[@,@]\|[@,@]\|…` doubling at every stage. On values that no multi-select produced, the factors add up to at most the number of elements written in the expression. Direct nesting, `{a: x, b: {c: y}}`, is accepted: the inner one takes the same input as the outer one |
| `abs`, `avg`, `ceil`, `floor`, `sum`, `length`, `type`, `to_number`, `contains`, `starts_with`, `ends_with` | read their arguments once and return a scalar; a string argument is charged by its length |
| `keys`, `values`, `reverse`, `sort`, `min`, `max` | one pass or one sort over one list or object; the result is no larger than the argument |
| `sort_by`, `min_by`, `max_by` | as above; the key expression is evaluated on single elements and its result is compared and dropped |
| `join` with a literal separator of at most 16 characters | the text is at most the joined strings plus 16 bytes per element. The text of a joined multi-select counts as a result of that multi-select, so `join('', [@,@])` cannot be chained |

Not in the subset: `map` (an expression per element into new values),
`to_string` (serializes, and so pays for every place a value is shared),
`merge`, `to_array`, `not_null` (only build or pick values), expression
references outside the three `_by` functions, and array and object literals.

The budget stays as a second line: an accepted expression that writes the same
linear operation hundreds of times over a large document still reaches it.

## What every built-in function can return

What a function does with its arguments is charged before it runs, by the
kind of work it does (`functionWork`): nothing for the functions that look at
one value (`length` of a list of a million elements costs nothing; a string
argument costs a step per 16 bytes, since the function may read it to its
end, and so does comparing two strings with `==` or as sort keys), a step per
element for the ones that scan, the elements for the ones that copy, and more
steps for a sort. A slice is charged by what it copies.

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
| `sort_by` | a new list of the same length (upstream sorted the argument in place; changed here) | charged as an argument and as a result; each comparison evaluates the expression, charged |
| `to_string` | the JSON text of the argument, which can be exponentially larger than the argument when it shares sub-values | serialized by `budget.marshal`, which charges every byte as it is written |
| `join` | the elements with the separator between them: up to `len(separator) × (n − 1)` bytes more than the arguments | the size is computed in 64 bits and charged before the string is built |
