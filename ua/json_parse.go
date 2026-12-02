// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"unicode/utf8"
)

// A small strict RFC 8259 parser that produces a tree.
//
// encoding/json is not used for the documents themselves because the decoder
// needs things it does not offer: a hard nesting limit that is enforced
// before anything is allocated for the nested value, rejection of duplicate
// member names (Part 6 §5.4.2.16), the member order, and numbers as text so
// that 64-bit integers and floats keep their exact value.
//
// A document is parsed twice. The first pass checks the syntax, counts the
// members of each array and object and adds up the memory the tree will take,
// without building anything; a document whose tree would take more than
// jsonTreeFactor bytes for each byte of the document, or minElementBudget, is
// refused with StatusBadEncodingLimitsExceeded before anything is allocated
// for it. The second pass builds the tree with arrays of exactly the counted
// size.

type jsonKind uint8

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

func (k jsonKind) String() string {
	return [...]string{"null", "boolean", "number", "string", "array", "object"}[k]
}

type jsonNode struct {
	kind jsonKind
	b    bool
	s    string // string value or number literal
	arr  []jsonNode
	keys []string // object member names, parallel to arr
}

// get returns the member with the given name.
func (n *jsonNode) get(key string) *jsonNode {
	if n == nil || n.kind != jsonObject {
		return nil
	}
	for i, k := range n.keys {
		if k == key {
			return &n.arr[i]
		}
	}
	return nil
}

func (n *jsonNode) isNull() bool { return n == nil || n.kind == jsonNull }

type jsonParser struct {
	data     []byte
	pos      int
	depth    int
	maxDepth int
	// scan is set in the first pass, which builds nothing.
	scan bool
	// left is what is left of the budget of the tree, in bytes.
	left int64
	// counts are the numbers of members of the arrays and objects that
	// are not empty, in the order they start; next is the one the second
	// pass takes next.
	counts []int32
	next   int
	// scratch takes the values of the first pass.
	scratch jsonNode
}

// jsonTreeFactor bounds the memory of the tree of a document by its size. A
// value takes a jsonNode (72 bytes on 64-bit platforms, 40 on 32-bit ones), a
// member name 16 bytes more, and strings and numbers their text, so the tree of
// a document takes up to some 37 bytes for each byte of it, of a document of
// numbers of one digit. Documents of numbers of more digits, of strings and of
// objects with names of a few characters take less than jsonTreeFactor.
const jsonTreeFactor = 32

var (
	jsonNodeSize   = int64(reflect.TypeFor[jsonNode]().Size())
	jsonStringSize = int64(reflect.TypeFor[string]().Size())
	jsonCountSize  = int64(reflect.TypeFor[int32]().Size())
)

func parseJSON(data []byte, maxDepth int) (*jsonNode, error) {
	// Each member takes a jsonNode of the budget, so a count fits an int32.
	budget := min(max(minElementBudget, jsonTreeFactor*int64(len(data))), math.MaxInt32*jsonNodeSize)
	p := &jsonParser{data: data, maxDepth: maxDepth, scan: true, left: budget - jsonNodeSize} // the root
	if err := p.document(&p.scratch); err != nil {
		return nil, err
	}
	p.scan, p.pos = false, 0
	var n jsonNode
	if err := p.document(&n); err != nil {
		return nil, err
	}
	return &n, nil
}

// document parses the whole document into n.
func (p *jsonParser) document(n *jsonNode) error {
	if err := p.value(n); err != nil {
		return err
	}
	p.space()
	if p.pos != len(p.data) {
		return p.errorf("unexpected data after the value")
	}
	return nil
}

// take counts size bytes of the tree in the first pass.
func (p *jsonParser) take(size int64) error {
	if !p.scan {
		return nil
	}
	p.left -= size
	if p.left < 0 {
		return fmt.Errorf("ua: json: offset %d: too many values for the size of the document: %w", p.pos, StatusBadEncodingLimitsExceeded)
	}
	return nil
}

// start returns the index of the count of an array or object that is not
// empty: a new one in the first pass, the next one in the second.
func (p *jsonParser) start() (int, error) {
	if p.scan {
		if err := p.take(jsonCountSize); err != nil {
			return 0, err
		}
		if len(p.counts) == cap(p.counts) { // double: append grows large slices by a quarter
			p.counts = slices.Grow(p.counts, max(16, len(p.counts)))
		}
		p.counts = append(p.counts, 0)
		return len(p.counts) - 1, nil
	}
	p.next++
	return p.next - 1, nil
}

// member counts a member of the array or object whose count is at i.
func (p *jsonParser) member(i int) {
	if p.scan {
		p.counts[i]++
	}
}

func (p *jsonParser) errorf(format string, args ...interface{}) error {
	return fmt.Errorf("ua: json: offset %d: %s: %w", p.pos, fmt.Sprintf(format, args...), StatusBadDecodingError)
}

func (p *jsonParser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) literal(lit string) bool {
	if len(p.data)-p.pos >= len(lit) && string(p.data[p.pos:p.pos+len(lit)]) == lit {
		p.pos += len(lit)
		return true
	}
	return false
}

func (p *jsonParser) value(n *jsonNode) error {
	p.space()
	if p.pos >= len(p.data) {
		return p.errorf("unexpected end of input")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object(n)
	case c == '[':
		return p.array(n)
	case c == '"':
		start := p.pos
		s, err := p.string()
		if err != nil {
			return err
		}
		n.kind, n.s = jsonString, s
		return p.take(int64(p.pos - start))
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number(n)
	case p.literal("true"):
		n.kind, n.b = jsonBool, true
	case p.literal("false"):
		n.kind = jsonBool
	case p.literal("null"):
		n.kind = jsonNull
	default:
		return p.errorf("unexpected character %q", c)
	}
	return nil
}

func (p *jsonParser) enter() error {
	p.depth++
	if p.depth > p.maxDepth {
		return fmt.Errorf("ua: json: offset %d: nesting exceeds %d levels: %w", p.pos, p.maxDepth, StatusBadEncodingLimitsExceeded)
	}
	return nil
}

func (p *jsonParser) object(n *jsonNode) error {
	if err := p.enter(); err != nil {
		return err
	}
	defer func() { p.depth-- }()
	n.kind = jsonObject
	p.pos++ // {
	p.space()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return nil
	}
	i, err := p.start()
	if err != nil {
		return err
	}
	if !p.scan {
		n.keys = make([]string, 0, p.counts[i])
		n.arr = make([]jsonNode, 0, p.counts[i])
	}
	var seen map[string]struct{}
	for {
		p.space()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return p.errorf("expected a member name")
		}
		start := p.pos
		key, err := p.string()
		if err != nil {
			return err
		}
		if err := p.take(jsonNodeSize + jsonStringSize + int64(p.pos-start)); err != nil {
			return err
		}
		p.member(i)
		if !p.scan { // the first pass has no names
			if seen, err = p.unique(n.keys, key, seen); err != nil {
				return err
			}
		}
		p.space()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return p.errorf("expected ':'")
		}
		p.pos++
		v := &p.scratch
		if !p.scan {
			n.keys = append(n.keys, key)
			n.arr = append(n.arr, jsonNode{})
			v = &n.arr[len(n.arr)-1]
		}
		if err := p.value(v); err != nil {
			return err
		}
		p.space()
		if p.pos >= len(p.data) {
			return p.errorf("unexpected end of input")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return nil
		default:
			return p.errorf("expected ',' or '}'")
		}
	}
}

// unique checks that key is not one of the names keys of an object. seen,
// once there are many names, holds them; it returns seen with key.
func (p *jsonParser) unique(keys []string, key string, seen map[string]struct{}) (map[string]struct{}, error) {
	if seen == nil {
		for _, k := range keys {
			if k == key {
				return nil, p.errorf("duplicate member %q", key)
			}
		}
		if len(keys) >= 16 { // keep large objects linear
			seen = make(map[string]struct{}, 2*len(keys))
			for _, k := range keys {
				seen[k] = struct{}{}
			}
		}
	} else if _, dup := seen[key]; dup {
		return nil, p.errorf("duplicate member %q", key)
	}
	if seen != nil {
		seen[key] = struct{}{}
	}
	return seen, nil
}

func (p *jsonParser) array(n *jsonNode) error {
	if err := p.enter(); err != nil {
		return err
	}
	defer func() { p.depth-- }()
	n.kind = jsonArray
	n.arr = []jsonNode{}
	p.pos++ // [
	p.space()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return nil
	}
	i, err := p.start()
	if err != nil {
		return err
	}
	if !p.scan {
		n.arr = make([]jsonNode, 0, p.counts[i])
	}
	for {
		if err := p.take(jsonNodeSize); err != nil {
			return err
		}
		p.member(i)
		v := &p.scratch
		if !p.scan {
			n.arr = append(n.arr, jsonNode{})
			v = &n.arr[len(n.arr)-1]
		}
		if err := p.value(v); err != nil {
			return err
		}
		p.space()
		if p.pos >= len(p.data) {
			return p.errorf("unexpected end of input")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return nil
		default:
			return p.errorf("expected ',' or ']'")
		}
	}
}

func (p *jsonParser) string() (string, error) {
	start := p.pos
	p.pos++ // opening quote
	simple := true
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == '"':
			raw := p.data[start : p.pos+1]
			p.pos++
			if p.scan {
				if !simple && !json.Valid(raw) {
					p.pos = start
					return "", p.errorf("invalid string")
				}
				return "", nil
			}
			if simple && utf8.Valid(raw) {
				return string(raw[1 : len(raw)-1]), nil
			}
			// Escapes, surrogate pairs and invalid UTF-8 are left to the
			// standard library.
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				p.pos = start
				return "", p.errorf("invalid string")
			}
			return s, nil
		case c == '\\':
			simple = false
			p.pos += 2
		case c < 0x20:
			return "", p.errorf("control character in string")
		default:
			p.pos++
		}
	}
	return "", p.errorf("unterminated string")
}

func (p *jsonParser) number(n *jsonNode) error {
	start := p.pos
	digits := func() int {
		i := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		return p.pos - i
	}
	if p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos < len(p.data) && p.data[p.pos] == '0' {
		p.pos++
	} else if digits() == 0 {
		return p.errorf("invalid number")
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if digits() == 0 {
			return p.errorf("invalid number")
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if digits() == 0 {
			return p.errorf("invalid number")
		}
	}
	if p.scan {
		n.kind = jsonNumber
		return p.take(int64(p.pos - start))
	}
	n.kind, n.s = jsonNumber, string(p.data[start:p.pos])
	return nil
}
