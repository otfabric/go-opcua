// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// tvl is a three-valued logic result (TRUE / FALSE / NULL) as required by the
// OPC UA ContentFilter evaluation rules (Part 4, §7.7).
type tvl uint8

const (
	tvlFalse tvl = iota
	tvlTrue
	tvlNull
)

func boolTVL(b bool) tvl {
	if b {
		return tvlTrue
	}
	return tvlFalse
}

// filterEvaluator evaluates a ContentFilter against a single candidate node
// or event.
//
// Every element evaluates to a *ua.Variant. A nil variant represents the NULL
// result; a Boolean variant represents TRUE/FALSE for the logical operators.
type filterEvaluator struct {
	srv      *Server
	node     *Node
	nodeID   *ua.NodeID
	typeDef  *ua.NodeID
	elements []*ua.ContentFilterElement
	visiting []bool // cycle detection over the element tree
	// done, memo and memoSt hold the result of each element once it has
	// been evaluated: an element referenced by several operands is
	// evaluated once, so evaluation is linear in the size of the filter.
	done   []bool
	memo   []*ua.Variant
	memoSt []ua.StatusCode
	// scope, if set, tells the References that the filter may follow and the
	// Attributes that it may read: one that it may not is NULL.
	scope *queryScope
	// event, if set, is the event that the WhereClause of an EventFilter is
	// evaluated for: a SimpleAttributeOperand is a field of it (event_filter.go).
	event eventView
	// views are the Views of InView.
	views *views
	// relations, relatedMemo and relatedLeft are the RelatedTo elements, what
	// they are for the nodes asked so far and the References that they may
	// still look at.
	relations   map[int]*relation
	relatedMemo map[relatedKey]bool
	relatedLeft int
	// like holds the compiled Like patterns that outlive the evaluation, nil
	// for none.
	like *likePatterns
	// steps are the steps the evaluation took, more than maxFilterSteps when it
	// had not enough of them.
	steps int
}

// operandArity maps each operator to its required operand count. A negative
// value means "at least abs(n) operands".
var operandArity = map[ua.FilterOperator]int{
	ua.FilterOperatorEquals:             2,
	ua.FilterOperatorIsNull:             1,
	ua.FilterOperatorGreaterThan:        2,
	ua.FilterOperatorLessThan:           2,
	ua.FilterOperatorGreaterThanOrEqual: 2,
	ua.FilterOperatorLessThanOrEqual:    2,
	ua.FilterOperatorLike:               2,
	ua.FilterOperatorNot:                1,
	ua.FilterOperatorBetween:            3,
	ua.FilterOperatorInList:             -2,
	ua.FilterOperatorAnd:                2,
	ua.FilterOperatorOr:                 2,
	ua.FilterOperatorCast:               2,
	ua.FilterOperatorInView:             1,
	ua.FilterOperatorOfType:             1,
	ua.FilterOperatorRelatedTo:          6,
	ua.FilterOperatorBitwiseAnd:         2,
	ua.FilterOperatorBitwiseOr:          2,
}

// evalFilter evaluates the WhereClause of a Query for one node. A nil or empty
// filter matches every node (TRUE).
func evalFilter(srv *Server, node *Node, filter *ua.ContentFilter) tvl {
	return evalFilterFor(srv, node, filter, nil)
}

// evalFilterFor is evalFilter for a query: its scope (nil: all) tells the
// attributes the filter may read and the References it may follow.
func evalFilterFor(srv *Server, node *Node, filter *ua.ContentFilter, scope *queryScope) tvl {
	if filter == nil || len(filter.Elements) == 0 {
		return tvlTrue
	}
	ev := newFilterEvaluator(srv, filter)
	ev.node, ev.nodeID, ev.typeDef = node, node.ID(), nodeTypeDefinition(node)
	ev.scope, ev.relatedLeft = scope, maxPathReferences
	if scope != nil {
		ev.views, ev.like = scope.views, scope.like
	}
	v, _ := ev.evalElement(0)
	return variantTVL(v)
}

// newFilterEvaluator returns the evaluator of filter, without a candidate.
func newFilterEvaluator(srv *Server, filter *ua.ContentFilter) *filterEvaluator {
	n := len(filter.Elements)
	return &filterEvaluator{
		srv:      srv,
		elements: filter.Elements,
		visiting: make([]bool, n),
		done:     make([]bool, n),
		memo:     make([]*ua.Variant, n),
		memoSt:   make([]ua.StatusCode, n),
	}
}

// maxFilterElements is the largest number of elements a ContentFilter of a
// Query or an EventFilter may have, and maxFilterOperands that of the operands
// of all its elements. A larger filter is rejected with
// Bad_ContentFilterInvalid or Bad_EventFilterInvalid (Part 4 §7.38.2, Table
// 179). The limits are those of this server: Part 4 §7.7 names none. The
// ServerCapabilities publish maxFilterElements as MaxWhereClauseParameters
// (bindServerCapabilities).
const (
	maxFilterElements = 256
	maxFilterOperands = 4096
)

// maxFilterSteps is how many steps the evaluation of a ContentFilter for one
// event or Node may take. A step is an element of an array or a byte of a text
// that is compared or converted; Like takes one for each byte of the pattern
// with each byte of the text. An operator that would need more is NULL, and so
// is each one after it. The limit is one of this server.
const maxFilterSteps = 1 << 19

// likeTextSteps is the least length Like counts for a text: what a short text
// costs is the pattern. For one that is compiled it is keptTextSteps.
const (
	likeTextSteps = 256
	keptTextSteps = 16
)

// operandSteps is the number of steps for a field of an event.
const operandSteps = 32

// tooLarge reports whether filter has more elements or operands than a
// ContentFilter may have.
func tooLarge(filter *ua.ContentFilter) bool {
	if filter == nil {
		return false
	}
	if len(filter.Elements) > maxFilterElements {
		return true
	}
	operands := 0
	for _, el := range filter.Elements {
		if el != nil {
			operands += len(el.FilterOperands)
		}
	}
	return operands > maxFilterOperands
}

// spend takes n steps, and reports whether the evaluation had them left.
func (ev *filterEvaluator) spend(n int) bool {
	ev.steps += min(n, maxFilterSteps+1-ev.steps)
	return ev.steps <= maxFilterSteps
}

// spendOn takes the steps of comparing or converting values.
func (ev *filterEvaluator) spendOn(values ...*ua.Variant) bool {
	for _, v := range values {
		if !ev.spendOnValue(reflect.ValueOf(v.Value()), 0) {
			return false
		}
	}
	return true
}

// maxValueDepth bounds the nesting of the values that spendOnValue looks into.
const maxValueDepth = 64

func (ev *filterEvaluator) spendOnValue(v reflect.Value, depth int) bool {
	if !ev.spend(1) || depth > maxValueDepth {
		return false
	}
	switch v.Kind() {
	case reflect.String:
		return ev.spend(v.Len())
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return ev.spend(v.Len())
		}
		for i := range v.Len() {
			if !ev.spendOnValue(v.Index(i), depth+1) {
				return false
			}
		}
	case reflect.Pointer, reflect.Interface:
		return v.IsNil() || ev.spendOnValue(v.Elem(), depth+1)
	case reflect.Struct:
		if v.Type() == timeType {
			return true
		}
		for i := range v.NumField() {
			if !ev.spendOnValue(v.Field(i), depth+1) {
				return false
			}
		}
	default:
	}
	return true
}

var timeType = reflect.TypeFor[time.Time]()

// validateFilter performs a structural validation pass without evaluating the
// filter against any node. It returns a ContentFilterResult with a per-element
// and per-operand status, and a boolean indicating whether the filter is sound
// enough to be evaluated.
func validateFilter(filter *ua.ContentFilter) (*ua.ContentFilterResult, bool) {
	if filter == nil || len(filter.Elements) == 0 {
		return nil, true
	}

	if tooLarge(filter) {
		return &ua.ContentFilterResult{
			ElementResults:         []*ua.ContentFilterElementResult{},
			ElementDiagnosticInfos: []*ua.DiagnosticInfo{},
		}, false
	}

	res, ok := checkFilter(filter)
	dropGoodOperands(res)
	return res, ok
}

// dropGoodOperands empties the operandStatusCodes of the elements that have no
// operand error: "This list is empty if no operand errors occurred" (Part 4
// Table 115).
func dropGoodOperands(res *ua.ContentFilterResult) {
	for _, er := range res.ElementResults {
		if !slices.ContainsFunc(er.OperandStatusCodes, func(st ua.StatusCode) bool { return st != ua.StatusGood }) {
			er.OperandStatusCodes = []ua.StatusCode{}
		}
	}
}

// checkFilter is validateFilter for a filter with elements, with a status for
// each operand.
func checkFilter(filter *ua.ContentFilter) (*ua.ContentFilterResult, bool) {
	ok := true
	res := &ua.ContentFilterResult{
		ElementResults:         make([]*ua.ContentFilterElementResult, len(filter.Elements)),
		ElementDiagnosticInfos: []*ua.DiagnosticInfo{},
	}

	for i, el := range filter.Elements {
		er := &ua.ContentFilterElementResult{StatusCode: ua.StatusGood}

		if _, known := operandArity[el.FilterOperator]; !known {
			er.StatusCode = ua.StatusBadFilterOperatorInvalid
			ok = false
		} else if !validArity(el.FilterOperator, len(el.FilterOperands)) {
			er.StatusCode = ua.StatusBadFilterOperandCountMismatch
			ok = false
		}

		er.OperandStatusCodes = make([]ua.StatusCode, len(el.FilterOperands))
		er.OperandDiagnosticInfos = []*ua.DiagnosticInfo{}
		for j, op := range el.FilterOperands {
			st := validateOperand(filter, i, op)
			er.OperandStatusCodes[j] = st
			if st != ua.StatusGood {
				if er.StatusCode == ua.StatusGood {
					er.StatusCode = ua.StatusBadFilterOperandInvalid
				}
				ok = false
			}
		}
		res.ElementResults[i] = er
	}

	return res, ok
}

func validArity(op ua.FilterOperator, n int) bool {
	want := operandArity[op]
	if want < 0 {
		return n >= -want
	}
	return n == want
}

// validateOperand checks that an operand decodes to a known operand type and,
// for element operands, references a valid forward element (no cycles).
func validateOperand(filter *ua.ContentFilter, elemIdx int, op *ua.ExtensionObject) ua.StatusCode {
	if op == nil || op.Value == nil {
		return ua.StatusBadFilterOperandInvalid
	}
	switch v := operandConcrete(op).(type) {
	case *ua.LiteralOperand:
		if v.Value == nil {
			return ua.StatusBadFilterLiteralInvalid
		}
		return ua.StatusGood
	case *ua.ElementOperand:
		if int(v.Index) >= len(filter.Elements) || int(v.Index) <= elemIdx {
			// Element operands must reference a later element to keep the
			// tree acyclic and forward-only.
			return ua.StatusBadFilterElementInvalid
		}
		return ua.StatusGood
	case *ua.AttributeOperand:
		return ua.StatusGood
	case *ua.SimpleAttributeOperand:
		return ua.StatusGood
	default:
		return ua.StatusBadFilterOperandInvalid
	}
}

// operandConcrete normalizes an operand ExtensionObject value to a pointer to
// its concrete operand type, handling both pointer and value forms.
func operandConcrete(op *ua.ExtensionObject) interface{} {
	switch v := op.Value.(type) {
	case *ua.LiteralOperand:
		if v == nil {
			return nil
		}
		return v
	case ua.LiteralOperand:
		return &v
	case *ua.ElementOperand:
		return v
	case ua.ElementOperand:
		return &v
	case *ua.AttributeOperand:
		return v
	case ua.AttributeOperand:
		return &v
	case *ua.SimpleAttributeOperand:
		return v
	case ua.SimpleAttributeOperand:
		return &v
	default:
		return nil
	}
}

// evalElement evaluates element i and returns its value (nil = NULL) and a
// status describing evaluation problems.
func (ev *filterEvaluator) evalElement(i int) (*ua.Variant, ua.StatusCode) {
	if i < 0 || i >= len(ev.elements) {
		return nil, ua.StatusBadFilterElementInvalid
	}
	if ev.done != nil && ev.done[i] {
		return ev.memo[i], ev.memoSt[i]
	}
	if ev.visiting[i] {
		return nil, ua.StatusBadFilterElementInvalid
	}
	ev.visiting[i] = true
	v, st := ev.evalElementOnce(i)
	ev.visiting[i] = false
	if ev.done != nil {
		ev.done[i], ev.memo[i], ev.memoSt[i] = true, v, st
	}
	return v, st
}

// evalElementOnce evaluates element i; evalElement memoises its result.
func (ev *filterEvaluator) evalElementOnce(i int) (*ua.Variant, ua.StatusCode) {
	el := ev.elements[i]
	if ev.event != nil && !eventOperator(el.FilterOperator) {
		return nil, ua.StatusBadFilterOperatorUnsupported
	}
	if !validArity(el.FilterOperator, len(el.FilterOperands)) {
		return nil, ua.StatusBadFilterOperandCountMismatch
	}

	switch el.FilterOperator {
	case ua.FilterOperatorAnd:
		a := variantTVL(ev.operand(el, 0))
		b := variantTVL(ev.operand(el, 1))
		return tvlVariant(andTVL(a, b)), ua.StatusGood
	case ua.FilterOperatorOr:
		a := variantTVL(ev.operand(el, 0))
		b := variantTVL(ev.operand(el, 1))
		return tvlVariant(orTVL(a, b)), ua.StatusGood
	case ua.FilterOperatorNot:
		return tvlVariant(notTVL(variantTVL(ev.operand(el, 0)))), ua.StatusGood

	case ua.FilterOperatorEquals:
		return ev.compareEq(el)
	case ua.FilterOperatorGreaterThan:
		return ev.compareOrd(el, func(c int) bool { return c > 0 })
	case ua.FilterOperatorLessThan:
		return ev.compareOrd(el, func(c int) bool { return c < 0 })
	case ua.FilterOperatorGreaterThanOrEqual:
		return ev.compareOrd(el, func(c int) bool { return c >= 0 })
	case ua.FilterOperatorLessThanOrEqual:
		return ev.compareOrd(el, func(c int) bool { return c <= 0 })

	case ua.FilterOperatorIsNull:
		null := ev.isNull(el)
		if !ev.spend(0) {
			return nil, ua.StatusGood
		}
		return tvlVariant(boolTVL(null)), ua.StatusGood

	case ua.FilterOperatorLike:
		return ev.evalLike(el)

	case ua.FilterOperatorBetween:
		return ev.evalBetween(el)

	case ua.FilterOperatorInList:
		return ev.evalInList(el)

	case ua.FilterOperatorCast:
		return ev.evalCast(el)

	case ua.FilterOperatorOfType:
		return ev.evalOfType(el)

	case ua.FilterOperatorInView:
		return ev.evalInView(el)

	case ua.FilterOperatorRelatedTo:
		return ev.evalRelatedTo(i)

	case ua.FilterOperatorBitwiseAnd:
		return ev.evalBitwise(el, true)
	case ua.FilterOperatorBitwiseOr:
		return ev.evalBitwise(el, false)

	default:
		return nil, ua.StatusBadFilterOperatorUnsupported
	}
}

// operand resolves operand j of element el to a *ua.Variant (nil = NULL).
func (ev *filterEvaluator) operand(el *ua.ContentFilterElement, j int) *ua.Variant {
	if j >= len(el.FilterOperands) {
		return nil
	}
	v, _ := ev.resolveOperand(el.FilterOperands[j])
	return v
}

func (ev *filterEvaluator) resolveOperand(op *ua.ExtensionObject) (*ua.Variant, ua.StatusCode) {
	if op == nil {
		return nil, ua.StatusBadFilterOperandInvalid
	}
	switch v := operandConcrete(op).(type) {
	case *ua.LiteralOperand:
		return v.Value, ua.StatusGood
	case *ua.ElementOperand:
		return ev.evalElement(int(v.Index))
	case *ua.AttributeOperand:
		if ev.event != nil {
			// It "may not be used in an EventFilter" (Part 4 §7.22.3).
			return nil, ua.StatusBadFilterOperandInvalid
		}
		return ev.resolveAttributeOperand(v), ua.StatusGood
	case *ua.SimpleAttributeOperand:
		if ev.event != nil {
			return ev.eventOperand(v), ua.StatusGood
		}
		return ev.resolveSimpleAttributeOperand(v), ua.StatusGood
	default:
		return nil, ua.StatusBadFilterOperandInvalid
	}
}

// eventOperand returns the field of the event of op, NULL without the steps for
// it.
func (ev *filterEvaluator) eventOperand(op *ua.SimpleAttributeOperand) *ua.Variant {
	if !ev.spend(operandSteps) || op.IndexRange != "" && !ev.spend(variantSize(ev.event.eventField(op))) {
		return nil
	}
	return ev.srv.whereField(ev.event, op)
}

// isNull reports whether the operand of IsNull "is a null value", or "a
// StatusCode instead of the field DataType" of an event (Part 4 Table 118).
func (ev *filterEvaluator) isNull(el *ua.ContentFilterElement) bool {
	v := ev.operand(el, 0)
	if isNullVariant(v) {
		return true
	}
	if rv := reflect.ValueOf(v.Value()); rv.Kind() == reflect.Slice && rv.IsNil() {
		return true
	}
	if ev.event == nil || v.Type() != ua.TypeIDStatusCode {
		return false
	}
	op, ok := operandConcrete(el.FilterOperands[0]).(*ua.SimpleAttributeOperand)
	if !ok {
		return false
	}
	typ, known := ev.srv.fieldType(ev.srv.eventDeclaration(ev.event.eventTypeID(), op.BrowsePath))
	return known && typ != ua.TypeIDStatusCode
}

func (ev *filterEvaluator) resolveAttributeOperand(op *ua.AttributeOperand) *ua.Variant {
	start := ev.nodeID
	if op.NodeID != nil && !op.NodeID.Equal(ua.NewTwoByteNodeID(0)) {
		start = op.NodeID
	}
	target := start
	if op.BrowsePath != nil && len(op.BrowsePath.Elements) > 0 {
		if !ev.sees(start) {
			return nil
		}
		resolved, st := ev.srv.resolveRelativePath(start, op.BrowsePath, ev.sees)
		if st != ua.StatusGood {
			return nil
		}
		target = resolved
	}
	return ev.readAttribute(target, op.AttributeID)
}

func (ev *filterEvaluator) resolveSimpleAttributeOperand(op *ua.SimpleAttributeOperand) *ua.Variant {
	target := ev.nodeID
	if len(op.BrowsePath) > 0 {
		// "The list of BrowseNames is equivalent to a RelativePath that
		// specifies forward references which are subtypes of the
		// HierarchicalReferences ReferenceType. All Nodes followed by the
		// browsePath shall be of the NodeClass Object or Variable" (Part 4
		// §7.7.4.5).
		rp := &ua.RelativePath{Elements: make([]*ua.RelativePathElement, len(op.BrowsePath))}
		for i, qn := range op.BrowsePath {
			rp.Elements[i] = &ua.RelativePathElement{
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
				IncludeSubtypes: true,
				TargetName:      qn,
			}
		}
		resolved, st := ev.srv.resolveRelativePath(target, rp, func(n *ua.NodeID) bool {
			class := ev.srv.nodeClass(n)
			return (class == ua.NodeClassObject || class == ua.NodeClassVariable) && ev.sees(n)
		})
		if st != ua.StatusGood {
			return nil
		}
		target = resolved
	}
	attr := op.AttributeID
	if attr == 0 {
		attr = ua.AttributeIDValue
	}
	return ev.readAttribute(target, attr)
}

// sees reports whether the filter may follow the References to and from a
// node.
func (ev *filterEvaluator) sees(n *ua.NodeID) bool {
	return ev.scope == nil || ev.scope.canBrowse(ev.srv)(n)
}

func (ev *filterEvaluator) readAttribute(nodeID *ua.NodeID, attr ua.AttributeID) *ua.Variant {
	if nodeID == nil {
		return nil
	}
	ns, err := ev.srv.Namespace(int(nodeID.Namespace()))
	if err != nil {
		return nil
	}
	var dv *ua.DataValue
	if ev.scope == nil {
		dv = ns.Attribute(nodeID, attr)
	} else {
		// A query: a NameSpace or a value function of the application is
		// called without the lock of the request (readAttribute), and the
		// decision is checked after it.
		st, b := ev.scope.readBound(ev.srv, nodeID, attr)
		if st != ua.StatusOK {
			return nil
		}
		ns = inRequest(ev.scope.ctx, b.boundTo(ns, 0))
		dv = readAttribute(ev.scope.ctx, ns, nodeID, attr)
		if ev.srv.holdsUnlessDeleted(&b, readPermission(attr)) != ua.StatusOK {
			return nil
		}
		dv = ev.srv.forSession(ev.scope.ctx, ev.scope.sess, ns, nodeID, attr, dv)
	}
	if dv == nil || dv.Value == nil {
		return nil
	}
	if dv.Status != ua.StatusOK && dv.Status != ua.StatusGood {
		return nil
	}
	return dv.Value
}

// --- comparison operators -------------------------------------------------

// equal is variantEquals, NULL without the steps for it.
func (ev *filterEvaluator) equal(a, b *ua.Variant) (eq, ok bool) {
	if !ev.spendOn(a, b) {
		return false, false
	}
	return variantEquals(a, b)
}

// order is variantOrder, NULL without the steps for it.
func (ev *filterEvaluator) order(a, b *ua.Variant) (c int, ordered tvl) {
	if !ev.spendOn(a, b) {
		return 0, tvlNull
	}
	return variantOrder(a, b)
}

func (ev *filterEvaluator) compareEq(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	a := ev.operand(el, 0)
	b := ev.operand(el, 1)
	eq, ok := ev.equal(a, b)
	if !ok {
		return nil, ua.StatusGood // NULL
	}
	return tvlVariant(boolTVL(eq)), ua.StatusGood
}

func (ev *filterEvaluator) compareOrd(el *ua.ContentFilterElement, keep func(int) bool) (*ua.Variant, ua.StatusCode) {
	c, ordered := ev.order(ev.operand(el, 0), ev.operand(el, 1))
	if ordered != tvlTrue {
		return tvlVariant(ordered), ua.StatusGood
	}
	return tvlVariant(boolTVL(keep(c))), ua.StatusGood
}

func (ev *filterEvaluator) evalBetween(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	a := ev.operand(el, 0)
	cLo, lo := ev.order(a, ev.operand(el, 1))
	cHi, hi := ev.order(a, ev.operand(el, 2))
	if lo == tvlNull || hi == tvlNull {
		return nil, ua.StatusGood // NULL
	}
	return tvlVariant(boolTVL(lo == tvlTrue && hi == tvlTrue && cLo >= 0 && cHi <= 0)), ua.StatusGood
}

func (ev *filterEvaluator) evalInList(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	a := ev.operand(el, 0)
	if a == nil {
		return nil, ua.StatusGood
	}
	sawNull := false
	for j := 1; j < len(el.FilterOperands); j++ {
		b := ev.operand(el, j)
		eq, ok := ev.equal(a, b)
		if !ok {
			sawNull = true
			continue
		}
		if eq {
			return tvlVariant(tvlTrue), ua.StatusGood
		}
	}
	if sawNull {
		return nil, ua.StatusGood
	}
	return tvlVariant(tvlFalse), ua.StatusGood
}

func (ev *filterEvaluator) evalLike(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	a := ev.operand(el, 0)
	pat := ev.operand(el, 1)
	if isNullVariant(a) || isNullVariant(pat) || !ev.spendOn(a, pat) {
		return nil, ua.StatusGood
	}
	s, ok1 := stringOf(a)
	p, ok2 := stringOf(pat)
	if !ok1 || !ok2 {
		// "resolves to FALSE if no operand can be resolved to a string".
		return tvlVariant(tvlFalse), ua.StatusGood
	}
	least := likeTextSteps
	if ev.like.keeps(el) {
		least = keptTextSteps
	}
	if t := max(len(s), least); len(p) > maxFilterSteps/t || !ev.spend(len(p)*t) {
		return nil, ua.StatusGood
	}
	re, err := ev.like.compile(el, p)
	if err != nil {
		return nil, ua.StatusGood
	}
	return tvlVariant(boolTVL(re.MatchString(s))), ua.StatusGood
}

func (ev *filterEvaluator) evalCast(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	src := ev.operand(el, 0)
	typ := nodeIDOperand(ev.operand(el, 1))
	if isNullVariant(src) || typ == nil {
		return nil, ua.StatusGood
	}
	to, ok := argumentBuiltinType(ev.srv, typ)
	if !ok || !ev.spendOn(src) {
		return nil, ua.StatusGood
	}
	return castVariant(src, to), ua.StatusGood
}

func (ev *filterEvaluator) evalOfType(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	typ := ev.operand(el, 0)
	if typ == nil {
		return tvlVariant(tvlFalse), ua.StatusGood
	}
	nid := typ.NodeID()
	if nid == nil {
		return tvlVariant(tvlFalse), ua.StatusGood
	}
	if ev.event != nil {
		return tvlVariant(boolTVL(ev.srv.eventTypeMatches(ev.event.eventTypeID(), nid))), ua.StatusGood
	}
	if ev.typeDef == nil {
		return tvlVariant(tvlFalse), ua.StatusGood
	}
	return tvlVariant(boolTVL(ev.srv.isSubtypeOf(ev.typeDef, nid))), ua.StatusGood
}

// evalInView returns "TRUE if the target Node is contained in the View defined
// by operand[0]. ... If operand[0] does not resolve to a NodeId that identifies
// a View Node, this operation shall always be False" (Part 4 §7.7.3).
func (ev *filterEvaluator) evalInView(el *ua.ContentFilterElement) (*ua.Variant, ua.StatusCode) {
	if ev.views == nil {
		ev.views = &views{srv: ev.srv}
	}
	view := nodeIDOperand(ev.operand(el, 0))
	return tvlVariant(boolTVL(view != nil && ev.views.of(view).hasNode(ev.nodeID))), ua.StatusGood
}

func (ev *filterEvaluator) evalBitwise(el *ua.ContentFilterElement, and bool) (*ua.Variant, ua.StatusCode) {
	a := ev.operand(el, 0)
	b := ev.operand(el, 1)
	if a == nil || b == nil {
		return nil, ua.StatusGood
	}
	x, ok1 := uint64Bits(a)
	y, ok2 := uint64Bits(b)
	if !ok1 || !ok2 {
		return nil, ua.StatusGood
	}
	if and {
		x &= y
	} else {
		x |= y
	}
	// "The result is an integer which matches the size of the largest
	// operand" (Part 4 Table 118); of two of one size an unsigned one, whose
	// values of the highest bit are kept.
	ta, tb := reflect.TypeOf(a.Value()), reflect.TypeOf(b.Value())
	t := ta
	if tb.Bits() > ta.Bits() || tb.Bits() == ta.Bits() && reflect.Zero(tb).CanUint() {
		t = tb
	}
	return ua.MustVariant(reflect.ValueOf(x).Convert(t).Interface()), ua.StatusGood
}

// uint64Bits returns an integer operand as the 64 bits of its two's
// complement, the way a smaller operand is widened to a UInt64.
func uint64Bits(v *ua.Variant) (uint64, bool) {
	switch x := v.Value().(type) {
	case uint8:
		return uint64(x), true
	case uint16:
		return uint64(x), true
	case uint32:
		return uint64(x), true
	case uint64:
		return x, true
	}
	n, ok := intOf(v)
	if !ok {
		return 0, false
	}
	if n >= 0 {
		return uint64(n), true
	}
	// ^n is not negative for a negative n, and ^uint64(^n) has the bits of n.
	return ^uint64(^n), true
}

// --- three-valued logic ---------------------------------------------------

func andTVL(a, b tvl) tvl {
	if a == tvlFalse || b == tvlFalse {
		return tvlFalse
	}
	if a == tvlNull || b == tvlNull {
		return tvlNull
	}
	return tvlTrue
}

func orTVL(a, b tvl) tvl {
	if a == tvlTrue || b == tvlTrue {
		return tvlTrue
	}
	if a == tvlNull || b == tvlNull {
		return tvlNull
	}
	return tvlFalse
}

func notTVL(a tvl) tvl {
	switch a {
	case tvlTrue:
		return tvlFalse
	case tvlFalse:
		return tvlTrue
	default:
		return tvlNull
	}
}

// variantTVL interprets a variant as a three-valued logic result.
func variantTVL(v *ua.Variant) tvl {
	if v == nil || v.Value() == nil {
		return tvlNull
	}
	b, ok := v.Value().(bool)
	if !ok {
		return tvlNull
	}
	return boolTVL(b)
}

// tvlVariant converts a three-valued result back to a variant (NULL -> nil).
func tvlVariant(t tvl) *ua.Variant {
	switch t {
	case tvlTrue:
		return ua.MustVariant(true)
	case tvlFalse:
		return ua.MustVariant(false)
	default:
		return nil
	}
}

// --- value helpers --------------------------------------------------------

// variantEquals compares two operands for equality with implicit conversion. It
// "resolves to FALSE if no implicit conversion is available and the operands are
// of different types", and if it fails (Part 4 Table 118). ok is false for a
// null operand (NULL result).
func variantEquals(a, b *ua.Variant) (eq, ok bool) {
	if isNullVariant(a) || isNullVariant(b) {
		return false, false
	}
	a, b, ok = commonOperands(a, b)
	return ok && equalValues(a.Value(), b.Value()), true
}

// variantOrder returns -1/0/1 for a<b / a==b / a>b, with "the same conversion
// rules as defined for Equals" (Part 4 Table 118). ordered is TRUE for operands
// that are ordered, FALSE if there is no conversion to a common type, and NULL
// for a null operand or a type that is not ordered.
func variantOrder(a, b *ua.Variant) (c int, ordered tvl) {
	if isNullVariant(a) || isNullVariant(b) {
		return 0, tvlNull
	}
	a, b, ok := commonOperands(a, b)
	if !ok {
		return 0, tvlFalse
	}
	return orderValues(a.Value(), b.Value())
}

func intOf(v *ua.Variant) (int64, bool) {
	switch x := v.Value().(type) {
	case int8:
		return int64(x), true
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint8:
		return int64(x), true
	case uint16:
		return int64(x), true
	case uint32:
		return int64(x), true
	case uint64:
		return int64(x), true
	default:
		return 0, false
	}
}

// stringOf returns the String of an operand that "resolves to a String".
func stringOf(v *ua.Variant) (string, bool) {
	v = implicitCast(v, ua.TypeIDString)
	if v == nil {
		return "", false
	}
	s, ok := v.Value().(string)
	return s, ok
}

func nodeIDOperand(v *ua.Variant) *ua.NodeID {
	if v == nil {
		return nil
	}
	if nid := v.NodeID(); nid != nil {
		return nid
	}
	if en := v.ExpandedNodeID(); en != nil {
		return en.NodeID
	}
	return nil
}

// maxLikePatterns is how many bytes the patterns that a likePatterns keeps have.
const maxLikePatterns = 1024

// likePatterns keeps the compiled literal Like patterns of a ContentFilter that
// is evaluated again and again. A nil one keeps none.
type likePatterns struct {
	mu       sync.Mutex
	compiled map[*ua.ContentFilterElement]*regexp.Regexp
	size     int
}

// keeps reports whether the pattern of the Like element el is compiled.
func (l *likePatterns) keeps(el *ua.ContentFilterElement) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.compiled[el] != nil
}

// compile returns the regular expression for pattern, that of the Like element
// el.
func (l *likePatterns) compile(el *ua.ContentFilterElement, pattern string) (*regexp.Regexp, error) {
	_, literal := operandConcrete(el.FilterOperands[1]).(*ua.LiteralOperand)
	if l == nil || !literal {
		return likeToRegexp(pattern)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if re := l.compiled[el]; re != nil {
		return re, nil
	}
	re, err := likeToRegexp(pattern)
	if err != nil || l.size+len(pattern) > maxLikePatterns {
		return re, err
	}
	if l.compiled == nil {
		l.compiled = make(map[*ua.ContentFilterElement]*regexp.Regexp)
	}
	l.compiled[el] = re
	l.size += len(pattern)
	return re, nil
}

// likeToRegexp translates an OPC UA Like pattern into a Go regular expression.
//
// Grammar (Part 4, §7.7.3, Table 120): % matches zero or more chars, _ matches a
// single char, [] a character set, [^] a negated set, and \ escapes the next
// character.
func likeToRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("(?s)^")
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch c {
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteString(".")
		case '\\':
			if i+1 < len(runes) {
				i++
				b.WriteString(regexp.QuoteMeta(string(runes[i])))
			} else {
				b.WriteString(regexp.QuoteMeta(string(c)))
			}
		case '[':
			// Copy the character class verbatim, converting a leading ^ into
			// a negated Go class. Find the matching ].
			j := i + 1
			b.WriteString("[")
			if j < len(runes) && runes[j] == '^' {
				b.WriteString("^")
				j++
			}
			for j < len(runes) && runes[j] != ']' {
				if runes[j] == '\\' && j+1 < len(runes) {
					b.WriteString(regexp.QuoteMeta(string(runes[j+1])))
					j += 2
					continue
				}
				b.WriteString(string(runes[j]))
				j++
			}
			b.WriteString("]")
			i = j
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
