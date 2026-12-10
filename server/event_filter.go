// SPDX-License-Identifier: MIT

package server

import (
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// maxSelectClauses is the largest number of SelectClauses of an EventFilter. A
// larger one is refused with Bad_EventFilterInvalid. The limit is one of this
// server, published as the MaxSelectClauseParameters of the
// ServerCapabilities (bindServerCapabilities).
const maxSelectClauses = 1024

// largeEventFilter reports whether ef has more SelectClauses, or a WhereClause
// with more elements or operands, than an EventFilter may have.
func largeEventFilter(ef *ua.EventFilter) bool {
	return len(ef.SelectClauses) > maxSelectClauses || tooLarge(ef.WhereClause)
}

// validateEventFilter validates an EventFilter for CreateMonitoredItems and
// ModifyMonitoredItems (Part 4 §7.22.3). It returns the state of the item, the
// EventFilterResult and Bad_EventFilterInvalid for a filter that is refused: one
// without a valid select clause ("At least one valid clause shall be
// specified"), or one that is too large (largeEventFilter). A filter with an
// error in another select clause, whose field is null, or in the WhereClause,
// whose element is NULL, is accepted.
func (s *Server) validateEventFilter(ef *ua.EventFilter) (*EventMonitoredItem, *ua.EventFilterResult, ua.StatusCode) {
	if ef == nil || len(ef.SelectClauses) == 0 || largeEventFilter(ef) {
		return nil, nil, ua.StatusBadEventFilterInvalid
	}
	emi := &EventMonitoredItem{SelectClauses: make([]*ua.SimpleAttributeOperand, len(ef.SelectClauses))}
	result := &ua.EventFilterResult{
		SelectClauseResults:         make([]ua.StatusCode, len(ef.SelectClauses)),
		SelectClauseDiagnosticInfos: []*ua.DiagnosticInfo{},
		WhereClauseResult:           &ua.ContentFilterResult{},
	}
	status := ua.StatusBadEventFilterInvalid
	for i, c := range ef.SelectClauses {
		st := s.selectClauseStatus(c)
		if result.SelectClauseResults[i] = st; st == ua.StatusOK {
			emi.SelectClauses[i], status = c, ua.StatusOK
		}
	}
	if ef.WhereClause != nil && len(ef.WhereClause.Elements) > 0 {
		emi.WhereClause = ef.WhereClause
		result.WhereClauseResult, emi.OfTypeNodeID = s.validateWhere(ef.WhereClause)
	}
	if status != ua.StatusOK {
		return nil, result, status
	}
	return emi, result, ua.StatusOK
}

// selectClauseStatus returns the error of a select clause that is "true for all
// possible Events" (Part 4 §7.22.3, Table 145). Bad_NodeIdUnknown is none of
// them: an application reports events with fields that no EventType declares
// ([BaseEvent]).
func (s *Server) selectClauseStatus(c *ua.SimpleAttributeOperand) ua.StatusCode {
	if c == nil || isNullNodeID(c.TypeDefinitionID) || s.isNoEventType(c.TypeDefinitionID) {
		return ua.StatusBadTypeDefinitionInvalid
	}
	if st := s.eventOperandStatus(c); st != ua.StatusOK {
		return st
	}
	if c.IndexRange == "" {
		return ua.StatusOK
	}
	field := s.eventDeclaration(c.TypeDefinitionID, c.BrowsePath)
	if typ, known := s.fieldType(field); known && typ != ua.TypeIDString && typ != ua.TypeIDByteString && hasScalarRank(field) {
		return ua.StatusBadTypeMismatch
	}
	return ua.StatusOK
}

// eventOperandStatus returns the error of the path, the Attribute or the
// IndexRange of a SimpleAttributeOperand of an EventFilter.
func (s *Server) eventOperandStatus(c *ua.SimpleAttributeOperand) ua.StatusCode {
	for _, q := range c.BrowsePath {
		if q == nil || q.Name == "" {
			return ua.StatusBadBrowseNameInvalid
		}
	}
	// "the Server is only required to support the Value Attribute for Variable
	// Nodes and the NodeId Attribute for Object Nodes" (Part 4 §7.22.3). The
	// Node of an empty path is the event, which is an Object.
	object := len(c.BrowsePath) == 0
	if n := s.eventDeclaration(c.TypeDefinitionID, c.BrowsePath); !object && n != nil {
		object = n.NodeClass() == ua.NodeClassObject
	}
	switch {
	case c.AttributeID == ua.AttributeIDValue && !object:
	case c.AttributeID == ua.AttributeIDNodeID && object:
	default:
		return ua.StatusBadAttributeIDInvalid
	}
	if c.IndexRange != "" {
		if _, err := ua.ParseNumericRanges(c.IndexRange); err != nil {
			return ua.StatusBadIndexRangeInvalid
		}
	}
	return ua.StatusOK
}

// isNoEventType reports whether typ is known not to be an EventType: a Node that
// is none, or no Node of namespace 0. The EventTypes of other namespaces may be
// those of an aggregating application.
func (s *Server) isNoEventType(typ *ua.NodeID) bool {
	return !s.isKnownEventType(typ) && (typ.Namespace() == 0 || s.nodeClass(typ) != ua.NodeClassUnspecified)
}

// eventDeclaration returns the InstanceDeclaration that path leads to from the
// EventType typ or a supertype (Part 4 §7.22.3), nil for none.
func (s *Server) eventDeclaration(typ *ua.NodeID, path []*ua.QualifiedName) *Node {
	if s == nil || len(path) == 0 || typ == nil {
		return nil
	}
	for range maxTypeDepth {
		n := s.Node(typ)
		if n == nil {
			return nil
		}
		for _, q := range path {
			if n = s.declaredChild(n, q); n == nil {
				break
			}
		}
		if n != nil {
			return n
		}
		if typ = s.superType(typ); typ == nil {
			return nil
		}
	}
	return nil
}

// declaredChild returns the Object or Variable that a forward hierarchical
// Reference with the BrowseName name leads to from n.
func (s *Server) declaredChild(n *Node, name *ua.QualifiedName) *Node {
	for _, r := range n.refsSnapshot() {
		if r == nil || r.BrowseName == nil || name == nil || *r.BrowseName != *name {
			continue
		}
		if c := s.childOf(r); c != nil {
			return c
		}
	}
	return nil
}

// childOf returns the Object or Variable the forward hierarchical Reference r
// leads to, nil for another Reference.
func (s *Server) childOf(r *ua.ReferenceDescription) *Node {
	if !r.IsForward || r.NodeID == nil {
		return nil
	}
	c := s.Node(r.NodeID.NodeID)
	if c == nil || c.NodeClass() != ua.NodeClassObject && c.NodeClass() != ua.NodeClassVariable ||
		!s.isSubtypeOf(r.ReferenceTypeID, ua.NewNumericNodeID(0, id.HierarchicalReferences)) {
		return nil
	}
	return c
}

// mandatoryEventFields returns the BrowsePaths of the Variables that the
// EventType typ and its supertypes declare with the ModellingRule Mandatory, all
// the way down, in the order they are found. The declaration of the subtype, which
// may override the one of a supertype, decides (Part 3 §6.3.3).
func (s *Server) mandatoryEventFields(typ *ua.NodeID) [][]*ua.QualifiedName {
	w := &fieldWalk{s: s, mandatory: map[string]bool{"": true}}
	base := ua.NewNumericNodeID(0, id.BaseEventType)
	for i := 0; typ != nil && i < maxTypeDepth; i++ {
		w.walk(s.Node(typ), nil, "")
		if typ.Equal(base) {
			break
		}
		if typ = s.superType(typ); typ == nil {
			typ = base // a type of another namespace that is no subtype of it
		}
	}
	return w.fields
}

// fieldWalk collects the Mandatory Variables below the types of a hierarchy.
type fieldWalk struct {
	s         *Server
	mandatory map[string]bool // by path
	on        []*Node         // the nodes of the path, each once
	fields    [][]*ua.QualifiedName
}

func (w *fieldWalk) walk(n *Node, path []*ua.QualifiedName, key string) {
	if n == nil || slices.Contains(w.on, n) {
		return
	}
	w.on = append(w.on, n)
	defer func() { w.on = w.on[:len(w.on)-1] }()
	for _, r := range n.refsSnapshot() {
		if r == nil || r.BrowseName == nil {
			continue
		}
		c := w.s.childOf(r)
		if c == nil {
			continue
		}
		p := append(slices.Clip(path), r.BrowseName)
		k := key + "/" + r.BrowseName.String()
		must, seen := w.mandatory[k]
		if !seen {
			rule := modellingRule(c)
			must = rule != nil && standardID(rule) == id.ModellingRuleMandatory
			w.mandatory[k] = must
			if must && c.NodeClass() == ua.NodeClassVariable {
				w.fields = append(w.fields, p)
			}
		}
		if must {
			w.walk(c, p, k)
		}
	}
}

// fieldType returns the built-in type of the DataType of the Variable n, and
// false for nil and where it is not known.
func (s *Server) fieldType(n *Node) (ua.TypeID, bool) {
	if n == nil {
		return 0, false
	}
	dv := n.getAttr(ua.AttributeIDDataType)
	if dv == nil {
		return 0, false
	}
	return argumentBuiltinType(s, nodeIDOperand(dv.Value))
}

// hasScalarRank reports whether the values of the Variable n are scalars.
func hasScalarRank(n *Node) bool {
	dv := n.getAttr(ua.AttributeIDValueRank)
	if dv == nil || dv.Value == nil {
		return false
	}
	rank, ok := dv.Value.Value().(int32)
	return ok && rank == valueRankScalar
}

// eventOperator reports whether op may be used in the WhereClause of an
// EventFilter: "Any basic FilterOperator in Table 118 may be used in the
// whereClause, however, only the OfType FilterOperator from Table 119 is
// permitted" (Part 4 §7.22.3).
func eventOperator(op ua.FilterOperator) bool {
	return op != ua.FilterOperatorInView && op != ua.FilterOperatorRelatedTo
}

// validateWhere validates the WhereClause of an EventFilter. It returns the type
// of the last valid OfType element as well.
func (s *Server) validateWhere(where *ua.ContentFilter) (*ua.ContentFilterResult, *ua.NodeID) {
	result, _ := checkFilter(where)
	defer dropGoodOperands(result)
	var ofType *ua.NodeID
	for i, el := range where.Elements {
		er := result.ElementResults[i]
		if !eventOperator(el.FilterOperator) {
			er.StatusCode = ua.StatusBadFilterOperatorUnsupported
			continue
		}
		for j, op := range el.FilterOperands {
			if er.OperandStatusCodes[j] != ua.StatusGood {
				continue
			}
			if st := s.whereOperandStatus(operandConcrete(op)); st != ua.StatusOK {
				er.OperandStatusCodes[j] = st
				if er.StatusCode == ua.StatusGood {
					er.StatusCode = ua.StatusBadFilterOperandInvalid
				}
			}
		}
		if el.FilterOperator != ua.FilterOperatorOfType || er.StatusCode != ua.StatusGood {
			continue
		}
		// "Any operand that resolves to a NodeId that identifies an ObjectType
		// or VariableType Node" (Part 4 Table 119).
		lit, ok := operandConcrete(el.FilterOperands[0]).(*ua.LiteralOperand)
		if !ok {
			continue
		}
		typ := lit.Value.NodeID()
		if typ == nil || s != nil && !s.isKnownEventType(typ) {
			er.StatusCode, er.OperandStatusCodes[0] = ua.StatusBadFilterOperandInvalid, ua.StatusBadFilterOperandInvalid
			continue
		}
		ofType = typ
	}
	return result, ofType
}

// whereOperandStatus returns the error of an operand of the WhereClause of an
// EventFilter (Part 4 Table 117).
func (s *Server) whereOperandStatus(operand any) ua.StatusCode {
	switch op := operand.(type) {
	case *ua.AttributeOperand:
		// "The AttributeOperand structure may not be used in an EventFilter"
		// (Part 4 Table 143).
		return ua.StatusBadFilterOperandInvalid
	case *ua.SimpleAttributeOperand:
		if !isNullNodeID(op.TypeDefinitionID) && s.isNoEventType(op.TypeDefinitionID) {
			return ua.StatusBadNotTypeDefinition
		}
		return s.eventOperandStatus(op)
	}
	return ua.StatusOK
}

// evalEventFilter reports whether an event passes a WhereClause: "A ContentFilter
// which evaluates to NULL after all elements are evaluated is evaluated as FALSE"
// (Part 4 §7.7.3).
//
// like, which may be nil, keeps the patterns of the filter for other events.
func (s *Server) evalEventFilter(event eventView, where *ua.ContentFilter, like *likePatterns) bool {
	if where == nil || len(where.Elements) == 0 {
		return true
	}
	left := maxFilterSteps
	pass, _ := s.passes(event, where, like, &left)
	return pass
}

// selectEventFields applies SelectClauses to an event, returning the event
// field values in order. Unknown fields resolve to null.
func (s *Server) selectEventFields(event eventView, clauses []*ua.SimpleAttributeOperand) []*ua.Variant {
	fields := make([]*ua.Variant, len(clauses))
	for i, clause := range clauses {
		fields[i] = s.selectField(event, clause)
	}
	return fields
}

// selectField returns the field of event that a select clause selects: null "if
// the selected field is not part of the Event or an error was returned in the
// selectClauseResults", and a StatusCode if it is "not available" (Part 4
// §7.22.3).
func (s *Server) selectField(event eventView, clause *ua.SimpleAttributeOperand) *ua.Variant {
	v, st := s.operandField(event, clause)
	if st != ua.StatusOK {
		return ua.MustVariant(st)
	}
	return v
}

// whereField returns the field of event of an operand of a WhereClause: "The
// Server shall use a null value if any error occurs" (Part 4 §7.22.3).
func (s *Server) whereField(event eventView, op *ua.SimpleAttributeOperand) *ua.Variant {
	v, st := s.operandField(event, op)
	if st != ua.StatusOK {
		return nil
	}
	return v
}

// nullField is the field of an event that does not have it.
var nullField = ua.MustVariant(nil)

// operandField returns the field of event that a SimpleAttributeOperand selects.
// The typeDefinitionId "restricts the operand to instances of the
// TypeDefinitionNode or one of its subtypes. ... if the typeDefinitionId is
// BaseEventType the Server shall evaluate the browsePath without considering"
// it (Part 4 §7.7.4.5).
func (s *Server) operandField(event eventView, op *ua.SimpleAttributeOperand) (*ua.Variant, ua.StatusCode) {
	if op == nil {
		return nullField, ua.StatusOK
	}
	if t := op.TypeDefinitionID; !isNullNodeID(t) && !s.eventTypeMatches(event.eventTypeID(), t) {
		return nullField, ua.StatusOK
	}
	switch {
	case op.AttributeID == ua.AttributeIDNodeID && len(op.BrowsePath) == 0: // the ConditionId
	case op.AttributeID == ua.AttributeIDValue, op.AttributeID == 0: // Value, of a PublishedEvents without it
	default:
		return nullField, ua.StatusOK
	}
	if r, ok := event.(*redactedEvent); ok && r.hides(op) {
		return nullField, ua.StatusBadUserAccessDenied
	}
	v := event.eventField(op)
	if op.IndexRange == "" || isNullVariant(v) {
		return v, ua.StatusOK
	}
	return fieldRange(v, op.IndexRange)
}

// fieldRange returns the elements of an array, the characters of a String or the
// bytes of a ByteString that an IndexRange selects. It "is ignored if ... the
// Value of a Variable is not an array" (Part 4 §7.7.4.5).
func fieldRange(v *ua.Variant, indexRange string) (*ua.Variant, ua.StatusCode) {
	if t := v.Type(); !v.IsArray() && t != ua.TypeIDString && t != ua.TypeIDByteString {
		return v, ua.StatusOK
	}
	return ua.SliceVariantRead(v, indexRange)
}
