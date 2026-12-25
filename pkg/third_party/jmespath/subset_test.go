package jmespath

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSearch_subset(t *testing.T) {
	var data any
	require.NoError(t, json.Unmarshal([]byte(`{
		"items": [
			{"Id": 1, "Name": "web", "Type": 1, "metadata": {"name": "web-0", "labels": {"app": "web"}}, "status": {"phase": "Running"}, "Names": ["/web"], "ports": [80, 443]},
			{"Id": 2, "Name": "db", "Type": 2, "metadata": {"name": "db-0", "labels": {"app": "db"}}, "status": {"phase": "Pending"}, "Names": ["/db"], "ports": [5432]}
		],
		"total": 2
	}`), &data))

	accepted := []struct {
		expression string
		want       string
	}{
		{expression: "total", want: `2`},
		{expression: "items[0].Name", want: `"web"`},
		{expression: "items[-1].metadata.name", want: `"db-0"`},
		{expression: "items[].Id", want: `[1,2]`},
		{expression: "items[*].metadata.name", want: `["web-0","db-0"]`},
		{expression: "items[0:1].Name", want: `["web"]`},
		{expression: "items[].ports[]", want: `[80,443,5432]`},
		{expression: "items[0].metadata.labels.*", want: `["web"]`},
		{expression: "items[].{id:Id,name:Name,type:Type}", want: `[{"id":1,"name":"web","type":1},{"id":2,"name":"db","type":2}]`},
		{expression: "items[].{name:metadata.name,phase:status.phase}", want: `[{"name":"web-0","phase":"Running"},{"name":"db-0","phase":"Pending"}]`},
		{expression: "items[].[Id, Names[0]]", want: `[[1,"/web"],[2,"/db"]]`},
		{expression: "items[].{id: Id, meta: {name: metadata.name, labels: metadata.labels}}", want: `[{"id":1,"meta":{"name":"web-0","labels":{"app":"web"}}},{"id":2,"meta":{"name":"db-0","labels":{"app":"db"}}}]`},
		{expression: "{count: length(items), names: items[].Name}", want: `{"count":2,"names":["web","db"]}`},
		{expression: "items[?status.phase == 'Running'].Name", want: `["web"]`},
		{expression: "items[?Type > `1` && !contains(Name, 'x')].Id", want: `[2]`},
		{expression: "items[?contains(metadata.name, 'web') || Id == `2`].{id: Id}", want: `[{"id":1},{"id":2}]`},
		{expression: "items[?starts_with(Name, 'w')] | [0].Name", want: `"web"`},
		{expression: "items[?ends_with(metadata.name, '-0')] | length(@)", want: `2`},
		{expression: "length(items)", want: `2`},
		{expression: "sort(keys(items[0].metadata))", want: `["labels","name"]`},
		{expression: "values(items[0].status)", want: `["Running"]`},
		{expression: "sort_by(items, &Name)[].Name", want: `["db","web"]`},
		{expression: "sort_by(items, &Name)[].{id: Id}", want: `[{"id":2},{"id":1}]`},
		{expression: "max_by(items, &Id).Name", want: `"db"`},
		{expression: "min_by(items, &length(ports)).Name", want: `"db"`},
		{expression: "sort(items[].Name)", want: `["db","web"]`},
		{expression: "reverse(items[].Id)", want: `[2,1]`},
		{expression: "[sum(items[].Id), avg(items[].Id), max(items[].Id), min(items[].Id)]", want: `[3,1.5,2,1]`},
		{expression: "join(', ', items[].Name)", want: `"web, db"`},
		{expression: "join(', ', sort(items[].Name))", want: `"db, web"`},
		{expression: "type(items)", want: `"array"`},
		{expression: "to_number('42')", want: `42`},
		{expression: "[abs(`-1`), ceil(`1.2`), floor(`1.8`)]", want: `[1,2,1]`},
		{expression: "items[].Name | [0]", want: `"web"`},
		{expression: "items[].{n: Name} | [0].n", want: `"web"`},
		{expression: "items[].{n: Name} | length(@)", want: `2`},
		{expression: "items[?Name == 'web'] | [0] | {id: Id}", want: `{"id":1}`},
	}

	for _, tt := range accepted {
		got, err := Search(context.Background(), tt.expression, data, DefaultLimits)
		require.NoError(t, err, tt.expression)

		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		assert.JSONEq(t, tt.want, string(encoded), tt.expression)
	}

	const twice = "a multi-select list or hash cannot be applied to the result of another one"

	refused := []struct {
		expression string
		want       string
	}{
		// A multi-select of a multi-select multiplies: by pipe, by
		// sub-expression, by projection, by index, by function.
		{expression: "[@,@] | [@,@]", want: twice},
		{expression: "{a:@,b:@} | {a:@,b:@}", want: twice},
		{expression: "[@,@].[@,@]", want: twice},
		{expression: "[@,@][0].[@,@]", want: twice},
		{expression: "items[].[@,@] | [].[@,@]", want: twice},
		{expression: "items[].[@,@][].[@,@]", want: twice},
		{expression: "items[].{a:@}[?a].{b:@}", want: twice},
		{expression: "[@,@][*].{a:@}", want: twice},
		{expression: "reverse([@,@]) | [@,@]", want: twice},
		{expression: "sort_by(items[].{a:@}, &a.Id)[].{b:@}", want: twice},
		{expression: "max_by(items[].{a:@}, &a.Id).{b:@}", want: twice},
		{expression: "values({a:@}) | [@,@]", want: twice},
		{expression: "(a || [@,@]) | [@,@]", want: twice},
		// The text of join holds its elements once per place, so it carries
		// the factor of a multi-select on.
		{expression: "total | join('', [@,@]) | join('', [@,@])", want: twice},
		{expression: "join('', [join('', [a,a]) | [@,@]])", want: twice},
		{expression: "[@,@] | items[?[@,@]]", want: twice},
		{expression: "sort_by([@,@], &[@,@])", want: twice},
		// Literals that carry data of their own.
		{expression: "`[0,0,0]`[*].[@]", want: "array and object literals are not supported"},
		{expression: "contains(`[1,2]`, Id)", want: "array and object literals are not supported"},
		{expression: "`{\"a\":1}`.a", want: "array and object literals are not supported"},
		// Functions that build values.
		{expression: "map(&Name, items)", want: "the function map() is not supported"},
		{expression: "to_string(@)", want: "the function to_string() is not supported"},
		{expression: "merge(@, @)", want: "the function merge() is not supported"},
		{expression: "to_array(@)", want: "the function to_array() is not supported"},
		{expression: "not_null(a, b)", want: "the function not_null() is not supported"},
		{expression: "zip(a, b)", want: "the function zip() is not supported"},
		{expression: "join(@, items[].Name)", want: "the separator of join() must be a literal string of at most 16 characters"},
		{expression: "join('12345678901234567', items[].Name)", want: "the separator of join() must be a literal string of at most 16 characters"},
		{expression: "&Name", want: "an expression reference (&) is only supported as the key of sort_by, min_by and max_by"},
		{expression: "length(&Name)", want: "an expression reference (&) is only supported as the key of sort_by, min_by and max_by"},
		{expression: "sort_by(&Name, items)", want: "an expression reference (&) is only supported as the key of sort_by, min_by and max_by"},
	}

	for _, tt := range refused {
		_, err := Search(context.Background(), tt.expression, data, DefaultLimits)

		var subset *SubsetError
		require.ErrorAs(t, err, &subset, "%s: got %v", tt.expression, err)
		assert.Contains(t, err.Error(), "unsupported expression: "+tt.want, tt.expression)
	}
}

// evaluate runs an expression of the subset and reports what the budget
// counted for it.
func evaluate(expression string, data any, limits Limits) (steps, bytes int64, err error) {
	ast, err := NewParser().Parse(expression)
	if err != nil {
		return 0, 0, err
	}

	if err := checkSubset(ast); err != nil {
		return 0, 0, err
	}

	budget := newBudget(context.Background(), limits)

	if _, err := newInterpreter(budget).Execute(ast, data); err != nil {
		return 0, 0, err
	}

	return budget.steps, budget.bytes, budget.err
}

// The property the subset exists for: for any accepted expression, the steps
// taken and the memory allocated stay under a fixed factor times the length
// of the expression times the size of the document. The same expressions on
// a document ten times the size cost at most ten times as much, give or take
// the constant: nothing compounds.
func TestSearch_subsetIsLinear(t *testing.T) {
	const (
		// Per character of expression and per value of the document.
		stepsFactor = 4
		// Per character of expression and per byte of the document.
		bytesFactor = 4
	)

	rng := rand.New(rand.NewPCG(7, 11))
	unlimited := Limits{Steps: 1 << 50, Bytes: 1 << 50, Depth: 256}

	accepted, refused := 0, 0
	worstSteps, worstBytes := 0.0, 0.0

	for _, size := range []int{20, 200, 2000} {
		text := subsetDocument(size)

		var data any
		require.NoError(t, json.Unmarshal([]byte(text), &data))

		values := int64(strings.Count(text, ",") + strings.Count(text, "{") + strings.Count(text, "[") + 1)

		for range 1500 {
			expression := randomSubsetExpression(rng, 1+rng.IntN(7), false)
			if len(expression) > 2000 {
				continue
			}

			steps, bytes, err := evaluate(expression, data, unlimited)

			var subset *SubsetError
			if errors.As(err, &subset) {
				refused++

				continue
			}

			if err != nil {
				continue // a type error: the generator does not track types
			}

			accepted++

			stepsRatio := float64(steps) / float64(int64(len(expression))*values)
			bytesRatio := float64(bytes) / float64(len(expression)*len(text))

			worstSteps, worstBytes = max(worstSteps, stepsRatio), max(worstBytes, bytesRatio)

			if stepsRatio > stepsFactor || bytesRatio > bytesFactor {
				t.Fatalf("document of %d items: %d steps (ratio %.1f), %d bytes (ratio %.1f) for\n%s", size, steps, stepsRatio, bytes, bytesRatio, expression)
			}
		}
	}

	t.Logf("%d accepted, %d refused by the generator's own mistakes; worst ratios: steps %.2f, bytes %.2f", accepted, refused, worstSteps, worstBytes)

	assert.Greater(t, accepted, 1000)
}

func subsetDocument(items int) string {
	parts := make([]string, items)
	for i := range parts {
		parts[i] = `{"Id": ` + strings.Repeat("1", 1+i%3) + `, "Name": "name-` + strings.Repeat("x", i%7) + `", "tags": ["a", "b", "c"], "meta": {"k": "v", "n": 3}, "sub": [{"p": 1}, {"p": 2}]}`
	}

	return `{"items": [` + strings.Join(parts, ",") + `], "total": 3}`
}

// randomSubsetExpression builds expressions from every construct of the
// subset. selected tracks the multi-select rule, so that most of what it
// builds is accepted; it nests multi-selects directly, which is allowed.
func randomSubsetExpression(rng *rand.Rand, depth int, selected bool) string {
	if depth == 0 {
		return []string{"items", "items[]", "items[*]", "items[0]", "total", "items[].tags[]", "items[].sub[]", "items[].meta", "@"}[rng.IntN(9)]
	}

	inner := func() string { return randomSubsetExpression(rng, depth-1, selected) }
	leaf := func() string {
		return []string{"Id", "Name", "tags", "meta.k", "sub[0].p", "tags[0]", "@"}[rng.IntN(7)]
	}

	choice := rng.IntN(20)
	if selected && choice < 4 {
		choice += 4
	}

	switch choice {
	case 0:
		return inner() + "[].{a: " + leaf() + ", b: " + leaf() + ", c: {d: " + leaf() + ", e: [" + leaf() + ", " + leaf() + "]}}"
	case 1:
		return inner() + "[*].[" + leaf() + ", " + leaf() + ", " + leaf() + "]"
	case 2:
		return "{x: " + inner() + ", y: " + inner() + "}"
	case 3:
		return "[" + inner() + ", " + inner() + ", length(" + inner() + ")]"
	case 4:
		return inner() + "[?" + leaf() + " == `1` || contains(Name, 'x')]"
	case 5:
		return inner() + "[?!(" + leaf() + ") && Id > `0`]"
	case 6:
		return inner() + "[]"
	case 7:
		return inner() + "[*]." + leaf()
	case 8:
		return inner() + " | " + []string{"[0]", "[-1]", "[::2]", "[1:5]", "length(@)", "reverse(@)", "[].Name", "[].tags[]"}[rng.IntN(8)]
	case 9:
		return "sort_by(" + inner() + ", &" + []string{"Id", "Name", "length(tags)"}[rng.IntN(3)] + ")"
	case 10:
		return "reverse(" + inner() + ")"
	case 11:
		return "max_by(" + inner() + ", &Id)"
	case 12:
		return "values(" + inner() + ")"
	case 13:
		return "keys(" + inner() + ")"
	case 14:
		return "join(', ', " + inner() + "[].Name)"
	case 15:
		return "sort(" + inner() + "[].Name)"
	case 16:
		return inner() + ".*"
	case 17:
		return inner() + "[::-1]"
	case 18:
		return "[sum(" + inner() + "[].Id), avg(" + inner() + "[].Id), type(" + inner() + ")]"
	default:
		return inner() + "[?" + leaf() + "]." + leaf()
	}
}

// A function that reads a string costs its length. Repeated over a long
// string, a few hundred characters of expression otherwise kept a core busy
// for minutes while the budget had counted next to nothing.
func TestSearch_readingALongStringIsCharged(t *testing.T) {
	document := strings.Repeat("x", 4<<20)

	for _, call := range []string{"length(@)", "contains(@, 'y')"} {
		steps, _, err := evaluate(call, document, DefaultLimits)
		require.NoError(t, err, call)
		assert.GreaterOrEqual(t, steps, int64(len(document)/bytesPerStep), call)

		repeated := "[" + strings.TrimSuffix(strings.Repeat("@,", 100), ",") + "][?" +
			strings.TrimSuffix(strings.Repeat("("+call+"||`true`)&&", 40), "&&") + "]"

		_, err = Search(context.Background(), repeated, document, DefaultLimits)

		var limit *LimitError
		require.ErrorAs(t, err, &limit, call)
	}
}

// The same for everything else that reads strings: a comparison, a sort, a
// sort by a string key, max and min. Each is charged by the bytes it reads, so
// that repeating it over long strings reaches the step limit instead of
// keeping a core busy.
func TestSearch_everyReadOfALongStringIsCharged(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	document := map[string]any{"s": long, "list": []any{long + "a", long + "b", long + "c"}, "items": []any{
		map[string]any{"k": long + "1"}, map[string]any{"k": long + "2"},
	}}

	for expression, readsAtLeast := range map[string]int{
		"s == s":                    len(long),
		"list[?@ == s]":             0, // different lengths: decided without reading
		"list[0] == list[0]":        len(long),
		"sort(list)":                3 * len(long),
		"max(list)":                 3 * len(long),
		"min(list)":                 3 * len(long),
		"sort_by(items, &k)[0].k":   2 * len(long),
		"max_by(items, &length(k))": 2 * len(long),
		"join('', list)":            3 * len(long),
		"contains(s, 'y')":          len(long),
		"starts_with(s, 'x')":       len(long),
		"length(s)":                 len(long),
	} {
		steps, _, err := evaluate(expression, document, DefaultLimits)
		require.NoError(t, err, expression)
		assert.GreaterOrEqual(t, steps, int64(readsAtLeast/bytesPerStep), expression)
	}

	// Repeated as often as the length limit allows, they reach the limit.
	for _, read := range []string{"s == s", "sort(list)", "max(list)", "sort_by(items, &k)"} {
		repeated := "[" + strings.TrimSuffix(strings.Repeat(read+",", 1900/(len(read)+1)), ",") + "]"

		_, err := Search(context.Background(), repeated, document, DefaultLimits)

		var limit *LimitError
		require.ErrorAs(t, err, &limit, read)
	}
}
