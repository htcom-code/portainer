package jmespath

import (
	"context"
	"fmt"
)

// Search evaluates a JMESPath expression against input data, within the
// given limits, and returns the result. It stops with the context's error
// when the context ends.
//
// This is the only entry point of this copy of go-jmespath: the upstream
// functions that evaluate without a bound are removed.
func Search(ctx context.Context, expression string, data any, limits Limits) (result any, err error) {
	// The interpreter asserts the types of function arguments in places and
	// panics on an expression it did not expect. For a caller that passes on
	// expressions written by someone else, that is an invalid expression.
	defer func() {
		if p := recover(); p != nil {
			result, err = nil, fmt.Errorf("invalid expression: %v", p)
		}
	}()

	budget := newBudget(ctx, limits)

	parser := NewParser()
	parser.maxDepth = limits.Depth

	ast, err := parser.Parse(expression)
	if err != nil {
		return nil, err
	}

	intr := newInterpreter(budget)

	result, err = intr.Execute(ast, data)
	if budget.err != nil {
		return nil, budget.err
	}

	return result, err
}
