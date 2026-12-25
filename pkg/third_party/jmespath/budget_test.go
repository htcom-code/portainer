package jmespath

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testLimits are small enough that an expression which exceeds them does so
// within milliseconds.
var testLimits = Limits{Steps: 200_000, Bytes: 4 << 20, Depth: 64}

func nest(depth int, wrap func(inner string) string) string {
	expression := "`0`"
	for range depth {
		expression = wrap(expression)
	}

	return expression
}

// measure runs one evaluation and reports its duration and how much it
// allocated in total, which bounds what it held at any one time.
func measure(t *testing.T, expression string, data any, limits Limits) (elapsed time.Duration, allocated uint64, err error) {
	t.Helper()

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	start := time.Now()
	_, err = search(context.Background(), expression, data, limits, false)
	elapsed = time.Since(start)

	runtime.ReadMemStats(&after)

	return elapsed, after.TotalAlloc - before.TotalAlloc, err
}

// expensiveExpressions ask for exponentially more work than their length, or
// for a multiple of a large document per character.
func expensiveExpressions() []struct{ name, expression, data string } {
	const ten = "`[0,0,0,0,0,0,0,0,0,0]`"

	return []struct{ name, expression, data string }{
		{name: "nested projections over a literal", expression: nest(10, func(inner string) string { return ten + "[*].[" + inner + "]" }), data: `1`},
		{name: "nested map over a literal", expression: nest(8, func(inner string) string { return "map(&" + inner + "," + ten + ")" }), data: `1`},
		{name: "nested filters that keep nothing", expression: nest(9, func(inner string) string { return ten + "[?" + inner + "]" }), data: `1`},
		{name: "doubling multi-select", expression: strings.Repeat("[@,@]|", 40) + "[@,@]|[][][][][][][][][][][][][][][][][][][][][][][][][][][][][][]", data: `1`},
		{name: "doubling and flattening", expression: strings.Repeat("[[*],[*]]|[]|", 40) + "[]", data: `[1,2,3]`},
		{name: "doubling hashes serialized", expression: strings.Repeat("{a:@,b:@}|", 40) + "to_string(@)", data: `1`},
		{name: "doubling multi-select serialized", expression: strings.Repeat("[@,@]|", 40) + "to_string(@)", data: `"x"`},
		{name: "doubling multi-select compared", expression: strings.Repeat("[@,@]|", 40) + "@ == @", data: `1`},
		{name: "doubling multi-select searched", expression: strings.Repeat("[@,@]|", 40) + "contains([@], @)", data: `1`},
		{name: "doubling join", expression: strings.Repeat("join('', [@,@])|", 40) + "@", data: `"xxxxxxxxxxxxxxxx"`},
		{name: "doubling merge of a wide object", expression: strings.Repeat("merge(@,@)|", 150) + "@", data: wideObject(5000)},
		{name: "repeated sort of a large list", expression: strings.Repeat("sort(@)|", 200) + "@", data: numberList(20_000)},
		{name: "repeated reverse of a large list", expression: strings.Repeat("reverse(@)|", 150) + "@", data: numberList(20_000)},
		{name: "repeated slice of a large list", expression: strings.Repeat("[::-1]|", 250) + "@", data: numberList(20_000)},
		{name: "values of values", expression: strings.Repeat("[values(@),values(@)]|[]|", 60) + "@", data: `{"a":1,"b":2}`},
		{name: "a search per element", expression: "map(&contains(`" + numberList(100) + "`, @), @)", data: numberList(50_000)},
	}
}

// The budget is the second line of defence: with the whole language allowed,
// as in the compliance tests, each of these is stopped by it, whichever
// construct does the multiplying.
func TestBudget_expensiveExpressionsAreStopped(t *testing.T) {
	for _, tt := range expensiveExpressions() {
		t.Run(tt.name, func(t *testing.T) {
			require.LessOrEqual(t, len(tt.expression), 2000, "the cases must fit the length limit of the caller")

			var data any
			require.NoError(t, json.Unmarshal([]byte(tt.data), &data))

			elapsed, allocated, err := measure(t, tt.expression, data, testLimits)

			var limit *LimitError
			require.ErrorAs(t, err, &limit, "got %v", err)
			assert.Less(t, elapsed, 2*time.Second)
			assert.Less(t, allocated, uint64(64<<20), "allocated %d MiB", allocated>>20)
		})
	}
}

// The first line: Search does not evaluate them at all. Nearly all are outside
// the subset; the few that are inside it (the same linear operation written
// many times over a large document) reach a limit.
func TestSearch_expensiveExpressionsAreRefused(t *testing.T) {
	refused := 0

	for _, tt := range expensiveExpressions() {
		var data any
		require.NoError(t, json.Unmarshal([]byte(tt.data), &data))

		start := time.Now()
		_, err := Search(context.Background(), tt.expression, data, testLimits)

		var (
			subset *SubsetError
			limit  *LimitError
		)

		require.True(t, errors.As(err, &subset) || errors.As(err, &limit), "%s: got %v", tt.name, err)
		assert.Less(t, time.Since(start), time.Second, tt.name)

		if subset != nil {
			refused++
		}
	}

	assert.GreaterOrEqual(t, refused, 12)
}

func wideObject(n int) string {
	fields := make([]string, n)
	for i := range fields {
		fields[i] = fmt.Sprintf(`"k%d":%d`, i, i)
	}

	return "{" + strings.Join(fields, ",") + "}"
}

func numberList(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}

	return "[" + strings.Join(items, ",") + "]"
}

func TestBudget_limitsAreNamed(t *testing.T) {
	big := make([]any, 1000)
	for i := range big {
		big[i] = "0123456789"
	}

	tests := []struct {
		name       string
		expression string
		limits     Limits
		want       string
	}{
		{name: "steps", expression: "[*].[@,@,@]", limits: Limits{Steps: 100, Bytes: 1 << 20, Depth: 64}, want: "expression exceeds the limit of 100 evaluation steps"},
		{name: "memory of lists", expression: "[*].[@,@,@]", limits: Limits{Steps: 1 << 20, Bytes: 8000, Depth: 64}, want: "expression exceeds the limit of 8000 bytes of memory"},
		{name: "memory of objects", expression: "[*].{a:@,b:@}", limits: Limits{Steps: 1 << 20, Bytes: 8000, Depth: 64}, want: "expression exceeds the limit of 8000 bytes of memory"},
		{name: "memory of text", expression: "to_string(@)", limits: Limits{Steps: 1 << 20, Bytes: 4096, Depth: 64}, want: "expression exceeds the limit of 4096 bytes of memory"},
		{name: "evaluation depth", expression: strings.Repeat("[", 20) + "@" + strings.Repeat("]", 20), limits: Limits{Steps: 1 << 20, Bytes: 1 << 20, Depth: 8}, want: "expression exceeds the limit of 8 levels of nesting"},
		{name: "parser depth", expression: strings.Repeat("(", 1000) + "@" + strings.Repeat(")", 1000), limits: Limits{Steps: 1 << 20, Bytes: 1 << 20, Depth: 16}, want: "expression exceeds the limit of 16 levels of nesting"},
	}

	for _, tt := range tests {
		_, err := search(context.Background(), tt.expression, big, tt.limits, false)
		require.EqualError(t, err, tt.want, tt.name)
	}

	// The same expressions are fine within the default limits.
	for _, tt := range tests[:4] {
		_, err := search(context.Background(), tt.expression, big, DefaultLimits, false)
		require.NoError(t, err, tt.name)
	}

	assert.Equal(t, Limits{Steps: 5_000_000, Bytes: 32 << 20, Depth: 64}, DefaultLimits)
}

// A caller that has gone away stops the evaluation: the context is looked at
// every few thousand steps.
func TestBudget_stopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	unlimited := Limits{Steps: 1 << 40, Bytes: 1 << 40, Depth: 64}
	expression := nest(9, func(inner string) string { return "`[0,0,0,0,0,0,0,0,0,0]`[?" + inner + "]" })

	start := time.Now()
	_, err := search(ctx, expression, nil, unlimited, false)

	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), time.Second)

	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start = time.Now()
	_, err = search(ctx, expression, nil, unlimited, false)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 2*time.Second)
}

// The budgeted replacements behave like the functions they replace.
func TestBudget_operationsKeepTheirMeaning(t *testing.T) {
	var data any
	require.NoError(t, json.Unmarshal([]byte(`{"a": [1, "two", null, true, {"k": [1, 2]}, 1.5], "b": {"z": 1, "y": "é\"<>&"}, "s": "text"}`), &data))

	tests := []struct {
		expression string
		want       string
	}{
		{expression: "to_string(a)", want: `"[1,\"two\",null,true,{\"k\":[1,2]},1.5]"`},
		{expression: "to_string(b)", want: `"{\"y\":\"é\\\"\\u003c\\u003e\\u0026\",\"z\":1}"`},
		{expression: "to_string(s)", want: `"text"`},
		{expression: "to_string(a[5])", want: `"1.5"`},
		{expression: "a == a", want: `true`},
		{expression: "a[4] == {k: [`1`, `2`]}", want: `true`},
		{expression: "a[4] == {k: [`1`, `3`]}", want: `false`},
		{expression: "a[4] != b", want: `true`},
		{expression: "b == b && s == 'text'", want: `true`},
		{expression: "contains(a, 'two')", want: `true`},
		{expression: "contains(a, a[4])", want: `true`},
		{expression: "contains(a, `3`)", want: `false`},
		{expression: "contains(s, 'ex')", want: `true`},
		{expression: "[a[0] == `1`, a[2] == `null`, a[3] == `true`, a[0] == '1']", want: `[true,true,true,false]`},
	}

	for _, tt := range tests {
		got, err := search(context.Background(), tt.expression, data, DefaultLimits, false)
		require.NoError(t, err, tt.expression)

		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		assert.JSONEq(t, tt.want, string(encoded), tt.expression)
	}
}

// Random expressions, built from everything that can multiply work: literals,
// projections, filters, flattening, multi-selects, pipes and functions. None
// may run long or allocate much, whatever it turns out to be; most are valid
// and many are expensive.
func TestBudget_randomExpressionsAreBounded(t *testing.T) {
	var data any
	require.NoError(t, json.Unmarshal([]byte(`{"items": `+numberList(200)+`, "obj": `+wideObject(50)+`, "s": "some text", "nested": [[1,2],[3,[4,5]]]}`), &data))

	rng := rand.New(rand.NewPCG(1, 2))

	const runs = 3000

	// Tight limits, so that a good share of the expressions reaches one.
	limits := Limits{Steps: 20_000, Bytes: 256 << 10, Depth: 64}

	// Four times what was charged, since slices and tables grow by doubling
	// and leave garbage behind; a few words per step; and room for the parser
	// and the literals of a 2,000 character expression.
	allocationBound := uint64(4*limits.Bytes + 32*limits.Steps + 2<<20)

	stopped, succeeded := 0, 0

	for i := range runs {
		// Half of them from a generator whose constructs all yield lists, so
		// that they nest without type errors and multiply for real.
		var expression string

		switch i % 3 {
		case 0:
			expression = randomListExpression(rng, 6+rng.IntN(24))
		case 1:
			expression = randomChain(rng, 2+rng.IntN(8))
		default:
			expression = randomExpression(rng, 1+rng.IntN(9))
		}

		if len(expression) > 2000 {
			continue
		}

		elapsed, allocated, err := measure(t, expression, data, limits)

		var limit *LimitError

		switch {
		case err == nil:
			succeeded++
		case errors.As(err, &limit):
			stopped++
		}

		// Bounded in time, and in memory by a fixed multiple of the limits:
		// what an evaluation allocates is what it was charged for, plus the
		// garbage of getting there.
		if elapsed > time.Second || allocated > allocationBound {
			t.Fatalf("run %d: %v, %d KiB allocated (bound %d KiB) for\n%s", i, elapsed, allocated>>10, allocationBound>>10, expression)
		}
	}

	t.Logf("%d expressions: %d evaluated, %d stopped by a limit, %d other errors", runs, succeeded, stopped, runs-succeeded-stopped)

	// The generator is only useful if it produces both kinds.
	assert.Greater(t, succeeded, runs/20)
	assert.Greater(t, stopped, runs/20)
}

func randomExpression(rng *rand.Rand, depth int) string {
	if depth == 0 {
		return []string{"@", "items", "obj", "s", "nested", "`0`", "`[0,0,0,0,0,0,0,0,0,0]`", "`{\"a\":[1,2,3],\"b\":\"x\"}`", "'text'", "items[0]", "obj.k1"}[rng.IntN(11)]
	}

	inner := func() string { return randomExpression(rng, depth-1) }

	switch rng.IntN(22) {
	case 0:
		return inner() + "[*].[" + inner() + "]"
	case 1:
		return inner() + "[?" + inner() + "]"
	case 2:
		return inner() + "[]"
	case 3:
		return "[" + inner() + "," + inner() + "]"
	case 4:
		return "{a:" + inner() + ",b:" + inner() + "}"
	case 5:
		return inner() + "|" + inner()
	case 6:
		return "map(&" + inner() + "," + inner() + ")"
	case 7:
		return "to_string(" + inner() + ")"
	case 8:
		return "join('', [" + inner() + "," + inner() + "])"
	case 9:
		return "merge(" + inner() + "," + inner() + ")"
	case 10:
		return "reverse(" + inner() + ")"
	case 11:
		return "sort_by(" + inner() + ", &" + inner() + ")"
	case 12:
		return inner() + " == " + inner()
	case 13:
		return "contains(" + inner() + "," + inner() + ")"
	case 14:
		return inner() + ".*"
	case 15:
		return inner() + "[::-1]"
	case 16:
		return "values(" + inner() + ")"
	case 17:
		return "to_array(" + inner() + ")"
	case 18:
		return "[" + inner() + "][0]"
	case 19:
		return inner() + " || " + inner()
	case 20:
		return "not_null(" + inner() + "," + inner() + ")"
	default:
		return "length(" + inner() + ")"
	}
}

// The result of join repeats its separator once per gap: a long separator and
// a list of empty strings make it far larger than the arguments. Each stage
// here multiplies the text by sixty.
func TestBudget_joinCannotOutgrowTheLimit(t *testing.T) {
	empties := "`[" + strings.TrimSuffix(strings.Repeat(`"",`, 60), ",") + "]`"
	expression := "to_string(@) | join(@," + empties + ") | join(@," + empties + ") | join(@," + empties + ")"

	data := map[string]any{"Version": strings.Repeat("v", 200)}

	elapsed, allocated, err := measure(t, expression, data, DefaultLimits)

	var limit *LimitError
	require.ErrorAs(t, err, &limit, "got %v", err)
	assert.Equal(t, "bytes of memory", limit.Limit)
	assert.Less(t, elapsed, time.Second)
	assert.Less(t, allocated, uint64(2*DefaultLimits.Bytes), "allocated %d MiB", allocated>>20)

	// One stage from just under the limit, with as many gaps as fit the
	// expression: nothing of that size is built.
	manyEmpties := "`[" + strings.TrimSuffix(strings.Repeat(`"",`, 600), ",") + "]`"
	separator := strings.Repeat("s", int(DefaultLimits.Bytes)/4)

	_, allocated, err = measure(t, "join(@,"+manyEmpties+")", separator, DefaultLimits)
	require.ErrorAs(t, err, &limit)
	assert.Less(t, allocated, uint64(2*DefaultLimits.Bytes), "allocated %d MiB", allocated>>20)

	// Within the limit it is the join it always was.
	result, err := search(context.Background(), "join(', ', @)", []any{"a", "b", "c"}, DefaultLimits, false)
	require.NoError(t, err)
	assert.Equal(t, "a, b, c", result)

	result, err = search(context.Background(), "[join('-', `[]`), join('-', `[\"x\"]`)]", true, DefaultLimits, false)
	require.NoError(t, err)
	assert.Equal(t, []any{"", "x"}, result)
}

// The upstream interpreter panics on some badly typed function calls, for
// example merge() of something that is not an object. That is an error here.
func TestBudget_panicsBecomeErrors(t *testing.T) {
	for _, expression := range []string{"merge(@, `[1]`)", "merge(`1`, `2`)"} {
		_, err := search(context.Background(), expression, map[string]any{"a": 1}, DefaultLimits, false)
		require.ErrorContains(t, err, "invalid expression", expression)
	}
}

func randomListExpression(rng *rand.Rand, depth int) string {
	if depth <= 0 {
		return []string{"items", "nested", "`[0,0,0,0,0,0,0,0,0,0]`", "`[[1,2],[3,4]]`", "values(obj)"}[rng.IntN(5)]
	}

	inner := func() string { return randomListExpression(rng, depth-1) }
	// Keeps the expression short where two operands are needed.
	short := func() string { return randomListExpression(rng, depth/4) }

	switch rng.IntN(12) {
	case 0:
		return inner() + "[*].[" + short() + "]"
	case 1:
		return inner() + "[?`true`]"
	case 2:
		return "[" + inner() + "," + short() + "][]"
	case 3:
		return "map(&" + short() + "," + inner() + ")"
	case 4:
		return "reverse(" + inner() + ")"
	case 5:
		return inner() + "[]"
	case 6:
		return inner() + "|[@,@][]"
	case 7:
		return "to_array(to_string(" + inner() + "))"
	case 8:
		return inner() + "[::-1]"
	case 9:
		return "[" + inner() + "==" + short() + "," + short() + "][]"
	case 10:
		return inner() + "|[@,@,@]"
	default:
		return "[" + inner() + "[*].[@,@]][]"
	}
}

// randomChain builds a pipeline of the functions that produce text, objects
// and lists from literals: join, to_string, merge, sort_by, max_by and map.
func randomChain(rng *rand.Rand, stages int) string {
	emptyStrings := func(n int) string {
		return "`[" + strings.TrimSuffix(strings.Repeat(`"",`, n), ",") + "]`"
	}

	letters := func(n int) string {
		return "`[" + strings.TrimSuffix(strings.Repeat(`"abcdefghijklmnop",`, n), ",") + "]`"
	}

	expression := []string{"s", "to_string(obj)", "to_string(items)", "'" + strings.Repeat("x", 100) + "'", "to_string(@)"}[rng.IntN(5)]

	for range stages {
		switch rng.IntN(10) {
		case 0, 1, 2:
			expression += " | join(@, " + emptyStrings(2+rng.IntN(120)) + ")"
		case 3:
			expression += " | join(@, " + letters(2+rng.IntN(30)) + ")"
		case 4:
			expression += " | to_string([@, @, @, @])"
		case 5:
			expression += " | to_string(merge({a: @}, {b: @}, {c: @}))"
		case 6:
			expression += " | join(@, map(&to_string(@), " + emptyStrings(2+rng.IntN(60)) + "))"
		case 7:
			expression += " | max_by([@, @], &length(@))"
		case 8:
			expression += " | join('', sort_by([@, @, @], &length(@)))"
		default:
			expression += " | join(@, [@, @, @, @])"
		}
	}

	return expression
}

// An error never contains a value. Upstream formatted the offending argument
// into its type errors: for a value that shares a sub-value in two million
// places that is gigabytes of text, and for any value it is data in an error.
func TestBudget_errorsNameTypesNotValues(t *testing.T) {
	expression := strings.Repeat("[@,@]|", 21) + "abs(@)"

	elapsed, allocated, err := measure(t, expression, "secret-value", testLimits)
	require.EqualError(t, err, "invalid argument type array, expected one of: number")
	assert.Less(t, elapsed, time.Second)
	assert.Less(t, allocated, uint64(1<<20))

	for expression, want := range map[string]string{
		"abs(@)":            "invalid argument type string, expected one of: number",
		"length(`5`)":       "invalid argument type number, expected one of: array, object, string",
		"sort_by(@, &a)":    "invalid argument type string, expected one of: array",
		"starts_with(@, a)": "invalid argument type null, expected one of: string",
		"nope(@)":           "unknown function: nope",
	} {
		_, err := search(context.Background(), expression, "secret-value", DefaultLimits, false)
		require.EqualError(t, err, want, expression)
	}

	// Syntax errors quote the expression, which is the caller's own text.
	_, err = Search(context.Background(), "a.[", "secret-value", DefaultLimits)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret-value")
}
