// SPDX-License-Identifier: MIT

package server

import (
	"strconv"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The RelatedTo operator (Part 4 §7.7.3, Table 119).

// relation is a RelatedTo element with its operands resolved: "TRUE if the
// target Node is of type operand[0] and is related to a NodeId of the type
// defined in operand[1] by the Reference type defined in operand[2]".
type relation struct {
	source, target relatedNodes
	// refTypes are operand[2] and, with operand[5], its subtypes.
	refTypes map[string]bool
	// hops is operand[3], 0 for all.
	hops uint32
	// subtype is set for "if a given type, set as operand[1], is a subtype of
	// another type set as operand[0] by setting operand[2] to the HasSubtype
	// ReferenceType and operand[3] to 0".
	subtype bool
}

// relatedNodes are the Nodes of operand[0] or operand[1]: those of a type, or
// "the referred to element returns a list of NodeIds" of another RelatedTo.
type relatedNodes struct {
	id *ua.NodeID
	// types are the type and, with operand[4], its subtypes.
	types map[string]bool
	// element is the index of the other RelatedTo, 0 for none: an element
	// refers to later ones.
	element int
}

// relatedKey is a RelatedTo element and a Node it was evaluated for.
type relatedKey struct {
	element int
	node    string
}

// evalRelatedTo evaluates the RelatedTo element i for the candidate: NULL when
// it needs more References than the server looks at.
func (ev *filterEvaluator) evalRelatedTo(i int) (*ua.Variant, ua.StatusCode) {
	related := ev.related(i, ev.nodeID, ev.typeDef)
	if ev.relatedLeft < 0 {
		return nil, ua.StatusGood
	}
	return tvlVariant(boolTVL(related)), ua.StatusGood
}

// related reports whether the RelatedTo element i is TRUE for the node n of
// the type typ.
func (ev *filterEvaluator) related(i int, n, typ *ua.NodeID) bool {
	key := relatedKey{i, n.String()}
	v, ok := ev.relatedMemo[key]
	if !ok {
		r := ev.relation(i)
		switch {
		case r == nil:
		case r.subtype:
			v = ev.reaches(r, r.source.id)
		default:
			v = ev.isOf(r.source, n, typ) && ev.reaches(r, n)
		}
		if ev.relatedMemo == nil {
			ev.relatedMemo = map[relatedKey]bool{}
		}
		ev.relatedMemo[key] = v
	}
	return v
}

// isOf reports whether n, a node of the type typ, is one of nodes.
func (ev *filterEvaluator) isOf(nodes relatedNodes, n, typ *ua.NodeID) bool {
	if nodes.element != 0 {
		return ev.related(nodes.element, n, typ)
	}
	return typ != nil && nodes.types[typ.String()]
}

// relation returns the RelatedTo element i, nil if an operand does not resolve
// "to an appropriate value then the result of this operation shall always be
// False".
func (ev *filterEvaluator) relation(i int) *relation {
	r, ok := ev.relations[i]
	if !ok {
		r = ev.resolveRelation(i)
		if ev.relations == nil {
			ev.relations = map[int]*relation{}
		}
		ev.relations[i] = r
	}
	return r
}

func (ev *filterEvaluator) resolveRelation(i int) *relation {
	el := ev.elements[i]
	if !validArity(el.FilterOperator, len(el.FilterOperands)) {
		return nil
	}
	subtypes := boolOperand(ev.operand(el, 4))
	source, ok1 := ev.relatedOperand(i, 0, subtypes)
	target, ok2 := ev.relatedOperand(i, 1, subtypes)
	refType := ev.typeOperand(el, 2)
	hops, ok3 := uint32Operand(ev.operand(el, 3))
	if !ok1 || !ok2 || !ok3 || !ev.srv.isReferenceType(refType) {
		return nil
	}
	r := &relation{
		source: source, target: target, hops: hops,
		refTypes: ev.typeSet(refType, boolOperand(ev.operand(el, 5))),
		subtype: hops == 0 && source.element == 0 && target.element == 0 &&
			refType.Equal(ua.NewNumericNodeID(0, id.HasSubtype)),
	}
	if r.subtype && !ev.sees(source.id) {
		return nil
	}
	return r
}

// relatedOperand resolves operand j of a RelatedTo, 0 or 1: "Any operand that
// resolves to a NodeId or ExpandedNodeId that identifies an ObjectType or
// VariableType Node or a reference to another element which is a RelatedTo
// operator".
func (ev *filterEvaluator) relatedOperand(i, j int, subtypes bool) (relatedNodes, bool) {
	el := ev.elements[i]
	if e, ok := operandConcrete(el.FilterOperands[j]).(*ua.ElementOperand); ok &&
		int(e.Index) > i && int(e.Index) < len(ev.elements) && ev.elements[e.Index].FilterOperator == ua.FilterOperatorRelatedTo {
		return relatedNodes{element: int(e.Index)}, true
	}
	typ := ev.typeOperand(el, j)
	if typ == nil {
		return relatedNodes{}, false
	}
	switch ev.srv.nodeClass(typ) {
	case ua.NodeClassObjectType, ua.NodeClassVariableType:
		return relatedNodes{id: typ, types: ev.typeSet(typ, subtypes)}, true
	default:
		return relatedNodes{}, false
	}
}

// typeOperand resolves operand j to a NodeId of this server, nil if it is none.
func (ev *filterEvaluator) typeOperand(el *ua.ContentFilterElement, j int) *ua.NodeID {
	v := ev.operand(el, j)
	if v == nil {
		return nil
	}
	en := v.ExpandedNodeID()
	if en == nil {
		return v.NodeID()
	}
	e, ok := ev.srv.resolve(en)
	if !ok || e.ServerIndex != 0 {
		return nil
	}
	return e.NodeID
}

// typeSet returns typ and, with subtypes, its subtypes.
func (ev *filterEvaluator) typeSet(typ *ua.NodeID, subtypes bool) map[string]bool {
	set := map[string]bool{typ.String(): true}
	if subtypes {
		for _, t := range getSubRefs(ev.srv, typ) {
			set[t.String()] = true
		}
	}
	return set
}

// reaches reports whether the References of r lead from the node start to one
// of its targets: "a NodeId of the type described in operand[1] is checked for
// at the depth specified by the hop", or with 0 hops at any: "the relationship
// is followed to its logical end in a forward direction and each Node is
// checked". An AddressSpace with a loop has a Node at every depth, so there is a
// limit to the References that are looked at for one candidate.
func (ev *filterEvaluator) reaches(r *relation, start *ua.NodeID) bool {
	sym := symmetricTypes{srv: ev.srv}
	level := []*ua.NodeID{start}
	seen := map[string]bool{}
	for hop := uint32(1); len(level) > 0 && (r.hops == 0 || hop <= r.hops); hop++ {
		if r.hops != 0 {
			seen = map[string]bool{}
		}
		var next []*ua.NodeID
		for _, from := range level {
			for _, ref := range ev.srv.references(from) {
				if ev.relatedLeft--; ev.relatedLeft < 0 {
					return false
				}
				to, typ := ev.relatedTarget(r, ref, &sym)
				if to == nil || seen[to.String()] {
					continue
				}
				seen[to.String()] = true
				if (r.hops == 0 || hop == r.hops) && ev.isTarget(r, to, typ) {
					return true
				}
				next = append(next, to)
			}
		}
		level = next
	}
	return false
}

// isTarget reports whether the node n of the type typ is a target of r.
func (ev *filterEvaluator) isTarget(r *relation, n, typ *ua.NodeID) bool {
	if r.subtype {
		return n.Equal(r.target.id)
	}
	return ev.isOf(r.target, n, typ)
}

// relatedTarget returns the Node that the Reference ref of r leads to and its
// type, nil if r does not follow it. "Symmetric References are always
// considered to be in forward direction" (Part 4 §5.9.2.2).
func (ev *filterEvaluator) relatedTarget(r *relation, ref *ua.ReferenceDescription, sym *symmetricTypes) (n, typ *ua.NodeID) {
	if ref == nil || ref.NodeID == nil || ref.NodeID.NodeID == nil || ref.NodeID.ServerIndex != 0 || ref.ReferenceTypeID == nil ||
		!r.refTypes[ref.ReferenceTypeID.String()] || !ref.IsForward && !sym.has(ref.ReferenceTypeID) {
		return nil, nil
	}
	e, ok := ev.srv.resolve(ref.NodeID)
	if !ok || !ev.sees(e.NodeID) {
		return nil, nil
	}
	switch p := ev.srv.pathNode(e.NodeID); {
	case p == nil:
		return nil, nil
	case p.node != nil:
		return p.id, nodeTypeDefinition(p.node)
	default:
		// A NameSpace without Nodes tells the type with the Reference.
		return p.id, expandedLocal(ref.TypeDefinition)
	}
}

// uint32Operand returns a value "implicitly convertible to UInt32" (Part 4
// §7.7.3, Table 121).
func uint32Operand(v *ua.Variant) (uint32, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.Value().(type) {
	case uint32:
		return x, true
	case uint16:
		return uint32(x), true
	case uint8:
		return uint32(x), true
	case int8:
		return uint32(x), x >= 0
	case int16:
		return uint32(x), x >= 0
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		n, err := strconv.ParseUint(x, 10, 32)
		return uint32(n), err == nil
	default:
		return 0, false
	}
}

// boolOperand returns a value "implicitly convertible to a Boolean; if this
// operand does not resolve to a Boolean, then a value of FALSE is used" (Part 4
// §7.7.3, Table 119 and Table 121).
func boolOperand(v *ua.Variant) bool {
	if v == nil {
		return false
	}
	switch x := v.Value().(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true") || x == "1"
	default:
		return false
	}
}
