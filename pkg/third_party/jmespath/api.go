package jmespath

import (
	"context"
	"errors"
)

// Search evaluates a JMESPath expression against input data and returns the
// result. It accepts the subset of the language whose cost is linear in the
// data (see subset.go) and refuses everything else with a SubsetError before
// anything is evaluated. The limits are a second line of defence; it stops
// with the context's error when the context ends.
//
// Search and SearchAll are the only entry points of this copy of go-jmespath:
// the upstream functions that evaluate without a bound are removed.
func Search(ctx context.Context, expression string, data any, limits Limits) (any, error) {
	return search(ctx, expression, data, limits, true)
}

// SearchAll is Search for the whole language. The cost of an expression then
// is not linear in the data: only the limits and the context bound it.
func SearchAll(ctx context.Context, expression string, data any, limits Limits) (any, error) {
	return search(ctx, expression, data, limits, false)
}

// search evaluates an expression; restricted confines it to the subset of
// subset.go.
func search(ctx context.Context, expression string, data any, limits Limits, restricted bool) (result any, err error) {
	// The interpreter asserts the types of function arguments in places and
	// panics on an expression it did not expect. For a caller that passes on
	// expressions written by someone else, that is an invalid expression.
	defer func() {
		if p := recover(); p != nil {
			// The value of the panic can hold data; its text is not passed on.
			_ = p
			result, err = nil, errors.New("invalid expression: the arguments of a function have the wrong type")
		}
	}()

	budget := newBudget(ctx, limits)

	parser := NewParser()
	parser.maxDepth = limits.Depth

	ast, err := parser.Parse(expression)
	if err != nil {
		return nil, err
	}

	if restricted {
		if err := checkSubset(ast); err != nil {
			return nil, err
		}
	}

	intr := newInterpreter(budget)

	result, err = intr.Execute(ast, data)
	if budget.err != nil {
		return nil, budget.err
	}

	return result, err
}
