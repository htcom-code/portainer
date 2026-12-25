package jmespath

// This file is not part of go-jmespath. It bounds the evaluation of an
// expression, so that an expression supplied by an untrusted caller cannot
// exhaust the process: the upstream interpreter evaluates whatever it is
// given, and a short expression can ask for an amount of work and memory that
// is exponential in its length.

import (
	"context"
	"fmt"
)

// Limits bound one evaluation. Every field must be positive.
type Limits struct {
	// Steps is the number of evaluation steps: one per syntax node evaluated
	// and one per element visited by a projection, filter, comparison,
	// function or slice.
	Steps int64
	// Bytes is the memory that the evaluation may allocate, in one total:
	// lists by their elements, objects by their entries, strings by their
	// length. The sizes charged are those of the Go values, rounded up.
	Bytes int64
	// Depth is the nesting of the expression, for parsing and for evaluation.
	Depth int
}

// DefaultLimits suit expressions that project API responses of a few megabytes.
var DefaultLimits = Limits{Steps: 5_000_000, Bytes: 32 << 20, Depth: 64}

// What the values of a decoded JSON document cost in memory, rounded up: a
// list element is an interface value, an object entry a key, an interface
// value and its share of the hash table, and a list or object has a header.
const (
	bytesPerElement = 16
	bytesPerEntry   = 80
	bytesPerValue   = 48
)

// LimitError reports which limit an evaluation exceeded.
type LimitError struct {
	Limit string
	Max   int64
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("expression exceeds the limit of %d %s", e.Max, e.Limit)
}

// contextCheckInterval is how many steps pass between two looks at the context.
const contextCheckInterval = 4096

// budget is what is left of the limits of one evaluation. Its first error is
// kept: parts of the interpreter drop the errors of their operands, and an
// exhausted budget must end the evaluation whatever they do.
type budget struct {
	ctx    context.Context
	limits Limits
	steps  int64
	bytes  int64
	depth  int
	err    error
}

func newBudget(ctx context.Context, limits Limits) *budget {
	return &budget{ctx: ctx, limits: limits}
}

func (b *budget) fail(limit string, maximum int64) error {
	if b.err == nil {
		b.err = &LimitError{Limit: limit, Max: maximum}
	}

	return b.err
}

// step charges n evaluation steps.
func (b *budget) step(n int) error {
	if b.err != nil {
		return b.err
	}

	before := b.steps
	b.steps += int64(n)

	if b.steps > b.limits.Steps {
		return b.fail("evaluation steps", b.limits.Steps)
	}

	if before/contextCheckInterval != b.steps/contextCheckInterval {
		if err := b.ctx.Err(); err != nil {
			b.err = err

			return err
		}
	}

	return nil
}

// memory charges n bytes of the one total.
func (b *budget) memory(n int64) error {
	if b.err != nil {
		return b.err
	}

	if n < 0 || n > b.limits.Bytes-b.bytes {
		return b.fail("bytes of memory", b.limits.Bytes)
	}

	b.bytes += n

	return nil
}

// alloc charges n elements of a list, and as many steps.
func (b *budget) alloc(n int) error {
	if err := b.memory(int64(n) * bytesPerElement); err != nil {
		return err
	}

	return b.step(n)
}

// entries charges n entries of an object, and as many steps.
func (b *budget) entries(n int) error {
	if err := b.memory(int64(n) * bytesPerEntry); err != nil {
		return err
	}

	return b.step(n)
}

// value charges the header of a new list or object.
func (b *budget) value() error {
	return b.memory(bytesPerValue)
}

// text charges n bytes of built strings.
func (b *budget) text(n int) error {
	if err := b.memory(int64(n)); err != nil {
		return err
	}

	return b.step(1 + n/64)
}

// textSize charges a number of bytes that does not fit an int on every
// platform, before anything of that size is built.
func (b *budget) textSize(n int64) error {
	if err := b.memory(n); err != nil {
		return err
	}

	return b.step(1)
}

// enter and leave count the nesting of the evaluation.
func (b *budget) enter() error {
	if b.err != nil {
		return b.err
	}

	if b.depth++; b.depth > b.limits.Depth {
		return b.fail("levels of nesting", int64(b.limits.Depth))
	}

	return nil
}

func (b *budget) leave() {
	b.depth--
}

// equal is a deep comparison of two values that charges the budget for every
// value it visits. reflect.DeepEqual would walk a value that shares one
// sub-value in many places once per place, without any bound.
func (b *budget) equal(left, right any) bool {
	if b.step(1) != nil {
		return false
	}

	switch l := left.(type) {
	case []any:
		r, ok := right.([]any)
		if !ok || len(l) != len(r) {
			return false
		}

		for i := range l {
			if !b.equal(l[i], r[i]) {
				return false
			}
		}

		return true
	case map[string]any:
		r, ok := right.(map[string]any)
		if !ok || len(l) != len(r) {
			return false
		}

		for key, value := range l {
			other, present := r[key]
			if !present || !b.equal(value, other) {
				return false
			}
		}

		return true
	case string:
		// Comparing two strings reads them, up to the shorter one.
		r, ok := right.(string)
		if !ok {
			return false
		}

		if len(l) != len(r) {
			return false
		}

		if b.step(len(l)/bytesPerStep) != nil {
			return false
		}

		return l == r
	default:
		return objsEqual(left, right)
	}
}

// marshal serializes a value like encoding/json does for the types a JSON
// document decodes to, and charges the budget for every byte.
func (b *budget) marshal(value any) (string, error) {
	var out []byte

	out, err := b.appendJSON(out, value)
	if err != nil {
		return "", err
	}

	return string(out), nil
}

func (b *budget) appendJSON(out []byte, value any) ([]byte, error) {
	before := len(out)

	switch typed := value.(type) {
	case []any:
		out = append(out, '[')

		for i, item := range typed {
			if i > 0 {
				out = append(out, ',')
			}

			var err error
			if out, err = b.appendJSON(out, item); err != nil {
				return nil, err
			}
		}

		return append(out, ']'), b.text(2)
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}

		sortStrings(keys)

		out = append(out, '{')

		for i, key := range keys {
			if i > 0 {
				out = append(out, ',')
			}

			encodedKey, err := jsonMarshal(key)
			if err != nil {
				return nil, err
			}

			out = append(append(out, encodedKey...), ':')

			if err := b.text(len(encodedKey) + 2); err != nil {
				return nil, err
			}

			if out, err = b.appendJSON(out, typed[key]); err != nil {
				return nil, err
			}
		}

		return append(out, '}'), b.text(2)
	default:
		encoded, err := jsonMarshal(value)
		if err != nil {
			return nil, err
		}

		out = append(out, encoded...)

		return out, b.text(len(out) - before)
	}
}
