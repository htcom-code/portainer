package jmespath

// This file is not part of go-jmespath. It defines the part of the language
// that Search accepts: the expressions whose work and result are linear in
// the document they are applied to, by construction. Limits on a general
// language were tried first, three times, and each time an expression was
// found that stayed inside them and still cost far more than they intended.
// README.md says for every accepted construct why it is linear.

import "fmt"

// SubsetError reports a construct that is not part of the accepted subset.
type SubsetError struct {
	Reason string
}

func (e *SubsetError) Error() string {
	return "unsupported expression: " + e.Reason
}

// maxJoinSeparator bounds the separator of join, so that the joined text is
// at most a small constant times the text it joins.
const maxJoinSeparator = 16

// functionKind says what a function returns, for the rule on multi-selects.
type functionKind int

const (
	// returnsScalar: a number, a boolean, a short string or null.
	returnsScalar functionKind = iota
	// returnsFromArguments: a list or a value taken from its arguments, or
	// a text that contains them.
	returnsFromArguments
)

// allowedFunctions are the functions of the subset. Not in it: map, which
// evaluates an expression per element into a new value and so can multiply;
// to_string, which serializes and so pays for every place a value is shared;
// merge, to_array and not_null, which only serve to build or pick values.
var allowedFunctions = map[string]functionKind{
	"abs": returnsScalar, "avg": returnsScalar, "ceil": returnsScalar, "floor": returnsScalar,
	"sum": returnsScalar, "length": returnsScalar, "type": returnsScalar, "to_number": returnsScalar,
	"contains": returnsScalar, "starts_with": returnsScalar, "ends_with": returnsScalar,
	"join": returnsFromArguments,
	"keys": returnsFromArguments, "values": returnsFromArguments,
	"sort": returnsFromArguments, "sort_by": returnsFromArguments, "reverse": returnsFromArguments,
	"min": returnsFromArguments, "max": returnsFromArguments,
	"min_by": returnsFromArguments, "max_by": returnsFromArguments,
}

// expressionArgument is the position of the expression reference in the
// functions that take one.
var expressionArgument = map[string]int{"sort_by": 1, "min_by": 1, "max_by": 1}

// checkSubset refuses an expression that is outside the subset.
func checkSubset(node ASTNode) error {
	_, err := checkNode(node, false)

	return err
}

// checkNode walks the syntax tree. selected says whether the value the node
// is applied to has already been through a multi-select; the result says the
// same of the value the node produces.
//
// That one bit carries the rule that keeps evaluation linear. A multi-select
// refers to its input once per element, so its result is as many times larger
// as it has elements. Applied to a result of a multi-select, that factor
// compounds: [@,@]|[@,@]|[@,@] doubles three times. Applied only to values
// that no multi-select produced, the factors add up instead, to at most the
// number of elements written in the expression.
func checkNode(node ASTNode, selected bool) (bool, error) {
	switch node.nodeType {
	case ASTEmpty, ASTCurrentNode, ASTIdentity, ASTField, ASTIndex, ASTSlice:
		return selected, nil
	case ASTLiteral:
		switch node.value.(type) {
		case nil, string, float64, bool:
			return false, nil
		default:
			return false, &SubsetError{Reason: "array and object literals are not supported; only strings, numbers, booleans and null"}
		}
	case ASTSubexpression, ASTIndexExpression, ASTPipe:
		var err error

		for _, child := range node.children {
			if selected, err = checkNode(child, selected); err != nil {
				return false, err
			}
		}

		return selected, nil
	case ASTFlatten:
		return checkNode(node.children[0], selected)
	case ASTProjection, ASTValueProjection, ASTFilterProjection:
		elements, err := checkNode(node.children[0], selected)
		if err != nil {
			return false, err
		}

		if node.nodeType == ASTFilterProjection {
			if _, err := checkNode(node.children[2], elements); err != nil {
				return false, err
			}
		}

		return checkNode(node.children[1], elements)
	case ASTMultiSelectList, ASTMultiSelectHash:
		if selected {
			return false, &SubsetError{Reason: "a multi-select list or hash cannot be applied to the result of another one; " +
				"select all the fields you need in a single multi-select (they can be nested: {a: x, b: {c: y}})"}
		}

		for _, child := range node.children {
			if _, err := checkNode(child, false); err != nil {
				return false, err
			}
		}

		return true, nil
	case ASTKeyValPair:
		return checkNode(node.children[0], selected)
	case ASTComparator, ASTNotExpression:
		for _, child := range node.children {
			if _, err := checkNode(child, selected); err != nil {
				return false, err
			}
		}

		return false, nil
	case ASTOrExpression, ASTAndExpression:
		// The result is one of the operands.
		result := false

		for _, child := range node.children {
			operand, err := checkNode(child, selected)
			if err != nil {
				return false, err
			}

			result = result || operand
		}

		return result, nil
	case ASTFunctionExpression:
		return checkFunction(node, selected)
	case ASTExpRef:
		return false, &SubsetError{Reason: "an expression reference (&) is only supported as the key of sort_by, min_by and max_by"}
	default:
		return false, &SubsetError{Reason: "unknown construct"}
	}
}

func checkFunction(node ASTNode, selected bool) (bool, error) {
	name, _ := node.value.(string)

	kind, ok := allowedFunctions[name]
	if !ok {
		return false, &SubsetError{Reason: fmt.Sprintf("the function %s() is not supported; supported are abs, avg, ceil, contains, ends_with, floor, "+
			"join, keys, length, max, max_by, min, min_by, reverse, sort, sort_by, starts_with, sum, to_number, type and values", name)}
	}

	if name == "join" {
		separator, isString := "", false
		if len(node.children) > 0 && node.children[0].nodeType == ASTLiteral {
			separator, isString = node.children[0].value.(string)
		}

		if !isString || len(separator) > maxJoinSeparator {
			return false, &SubsetError{Reason: fmt.Sprintf("the separator of join() must be a literal string of at most %d characters", maxJoinSeparator)}
		}
	}

	result := false

	for i, arg := range node.children {
		if arg.nodeType == ASTExpRef {
			if position, takesOne := expressionArgument[name]; !takesOne || position != i {
				return false, &SubsetError{Reason: "an expression reference (&) is only supported as the key of sort_by, min_by and max_by"}
			}

			// The key is computed from an element of the list; what it
			// produces is compared and dropped.
			if _, err := checkNode(arg.children[0], result || selected); err != nil {
				return false, err
			}

			continue
		}

		fromArgument, err := checkNode(arg, selected)
		if err != nil {
			return false, err
		}

		result = result || fromArgument
	}

	if kind == returnsScalar {
		return false, nil
	}

	return result, nil
}
