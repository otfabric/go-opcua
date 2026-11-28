// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// MethodHandler is the callback signature for server-side method implementations.
//
// Register handlers with [Server.RegisterMethod]. The handler receives the
// object and method NodeIDs along with the input arguments, and returns
// output arguments and a status code.
type MethodHandler func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// MethodService implements the Method Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11
type MethodService struct {
	srv *Server
}

// Call implements the OPC UA Call service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11.2
func (s *MethodService) Call(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.CallRequest](r)
	if err != nil {
		return nil, err
	}

	results := make([]*ua.CallMethodResult, len(req.MethodsToCall))

	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)
	ac := s.srv.cfg.accessController

	for i, m := range req.MethodsToCall {
		m = s.srv.instanceMethod(m)
		done := noDone
		if m.MethodID != nil {
			var allowed ua.StatusCode
			outside(ctx, func(ctx context.Context) { allowed = ac.CheckCall(ctx, sess.handle(), m.MethodID) })
			if allowed != ua.StatusOK {
				results[i] = &ua.CallMethodResult{StatusCode: allowed}
				continue
			}
			if node := s.srv.Node(m.MethodID); node != nil {
				if st := checkAccessRestrictions(sc, node); st != ua.StatusOK {
					results[i] = &ua.CallMethodResult{StatusCode: st}
					continue
				}
			}
			var st ua.StatusCode
			if st, done = s.srv.guardCall(ctx, sess, m.ObjectID, m.MethodID); st != ua.StatusOK {
				results[i] = &ua.CallMethodResult{StatusCode: st}
				continue
			}
		}
		mctx := withMethodCaller(ctx, sess, sc)
		if caller, ok := MethodCallerFromContext(mctx); ok && req.RequestHeader != nil {
			caller.AuditEntryID = req.RequestHeader.AuditEntryID
			caller.SpanContext = spanContextOf(req.RequestHeader)
		}
		results[i] = s.callMethodDone(mctx, m, done)
	}

	return &ua.CallResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, nil
}

// callMethodDone is callMethod, then done.
func (s *MethodService) callMethodDone(ctx context.Context, m *ua.CallMethodRequest, done func()) *ua.CallMethodResult {
	defer done()
	return s.callMethod(ctx, m)
}

func (s *MethodService) callMethod(ctx context.Context, m *ua.CallMethodRequest) *ua.CallMethodResult {
	if m.ObjectID == nil || m.MethodID == nil {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadMethodInvalid}
	}

	// Check that the object node exists.
	objNode := s.srv.Node(m.ObjectID)
	if objNode == nil {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}

	// Look up the registered handler.
	s.srv.mu.Lock()
	h, ok := s.srv.methods[methodKey(m.ObjectID, m.MethodID)]
	s.srv.mu.Unlock()

	if !ok {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadMethodInvalid}
	}

	// Validate input arguments against the method's InputArguments property
	// when declared (IEC 62541-4 Call Service).
	if result := validateMethodInputs(s.srv, m.MethodID, m.InputArguments); result != nil {
		return result
	}

	outputs, status := h(ctx, m.ObjectID, m.MethodID, m.InputArguments)
	// "The list shall be empty if the statusCode Severity is Bad" (OPC
	// 10000-4 §5.12.2.2, outputArguments). The inputArgumentResults stay
	// empty: the handler names no argument, and the list "is empty unless
	// the operation level result is Bad_InvalidArgument" and then "has the
	// same length as the inputArguments list" when populated.
	if isBad(status) {
		outputs = nil
	}
	return &ua.CallMethodResult{
		StatusCode:                   status,
		InputArgumentResults:         []ua.StatusCode{},
		InputArgumentDiagnosticInfos: []*ua.DiagnosticInfo{},
		OutputArguments:              outputs,
	}
}

// instanceMethod returns the call of the Method of the Object when the
// MethodId of m is the InstanceDeclaration of that Method: a Method of the
// ObjectType of the Object, or of one of its supertypes, with the
// BrowseName of a Method of the Object that has a handler (Part 4
// §5.11.2.2; UA-.NETStandard calls the FileType methods of a TrustList that
// way). Otherwise, or when the pair has a handler itself, it returns m.
func (s *Server) instanceMethod(m *ua.CallMethodRequest) *ua.CallMethodRequest {
	if m == nil || m.ObjectID == nil || m.MethodID == nil {
		return m
	}
	s.mu.Lock()
	_, ok := s.methods[methodKey(m.ObjectID, m.MethodID)]
	s.mu.Unlock()
	if ok {
		return m
	}
	obj, decl := s.Node(m.ObjectID), s.Node(m.MethodID)
	if obj == nil || decl == nil || decl.NodeClass() != ua.NodeClassMethod {
		return m
	}
	declared := false
	seen := map[string]bool{}
	for t := nodeTypeDefinition(obj); t != nil && !declared && !seen[t.String()]; t = s.superType(t) {
		seen[t.String()] = true
		declared = hasComponent(s.Node(t), m.MethodID)
	}
	if !declared {
		return m
	}
	name := decl.BrowseName()
	for _, r := range obj.refsSnapshot() {
		if r == nil || !r.IsForward || r.ReferenceTypeID == nil || r.ReferenceTypeID.IntID() != id.HasComponent || r.NodeID == nil {
			continue
		}
		target := s.Node(r.NodeID.NodeID)
		if target == nil || target.NodeClass() != ua.NodeClassMethod {
			continue
		}
		if bn := target.BrowseName(); bn == nil || name == nil || bn.Name != name.Name || bn.NamespaceIndex != name.NamespaceIndex {
			continue
		}
		s.mu.Lock()
		_, ok := s.methods[methodKey(m.ObjectID, target.ID())]
		s.mu.Unlock()
		if ok {
			out := *m
			out.MethodID = target.ID()
			return &out
		}
	}
	return m
}

// hasComponent reports whether n has a forward HasComponent reference to
// target.
func hasComponent(n *Node, target *ua.NodeID) bool {
	if n == nil {
		return false
	}
	for _, r := range n.refsSnapshot() {
		if r != nil && r.IsForward && r.ReferenceTypeID != nil && r.ReferenceTypeID.IntID() == id.HasComponent &&
			r.NodeID != nil && r.NodeID.NodeID.Equal(target) {
			return true
		}
	}
	return false
}

// validateMethodInputs checks argument count and built-in type compatibility
// against the method node's InputArguments property. Returns nil when
// validation passes (or when no InputArguments property is declared and
// zero arguments were supplied).
//
// The results follow OPC 10000-4 §5.12.2.2 and §5.12.2.4: too few or too
// many arguments are Bad_ArgumentsMissing and Bad_TooManyArguments (Table
// 61) with no inputArgumentResults, which are "empty unless the operation
// level result is Bad_InvalidArgument"; an argument of the wrong type makes
// the result Bad_InvalidArgument ("if at least one input argument broke a
// constraint (e.g. wrong data type ...)"), with one inputArgumentResult per
// input argument, Bad_TypeMismatch (Table 62) for each wrong one.
func validateMethodInputs(srv *Server, methodID *ua.NodeID, inputs []*ua.Variant) *ua.CallMethodResult {
	expected := declaredInputArguments(srv, methodID)
	// No InputArguments property: treat as zero-argument method.
	if expected == nil {
		if len(inputs) > 0 {
			return &ua.CallMethodResult{StatusCode: ua.StatusBadTooManyArguments}
		}
		return nil
	}
	if len(inputs) < len(expected) {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadArgumentsMissing}
	}
	if len(inputs) > len(expected) {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadTooManyArguments}
	}

	results := make([]ua.StatusCode, len(inputs))
	mismatch := false
	for i, arg := range expected {
		if !variantMatchesArgument(srv, inputs[i], arg) {
			results[i] = ua.StatusBadTypeMismatch
			mismatch = true
		} else {
			results[i] = ua.StatusOK
		}
	}
	if mismatch {
		return &ua.CallMethodResult{
			StatusCode:           ua.StatusBadInvalidArgument,
			InputArgumentResults: results,
		}
	}
	return nil
}

// declaredInputArguments reads the InputArguments property of a method node.
// Returns nil when the property is absent (zero declared inputs).
func declaredInputArguments(srv *Server, methodID *ua.NodeID) []*ua.Argument {
	methodNode := srv.Node(methodID)
	if methodNode == nil {
		return nil
	}
	for _, ref := range methodNode.refsSnapshot() {
		if ref == nil || ref.BrowseName == nil || ref.NodeID == nil || ref.NodeID.NodeID == nil {
			continue
		}
		// The forward HasProperty of the method; the inverse one leads to
		// the parent of a Property.
		if !ref.IsForward || ref.ReferenceTypeID == nil || ref.ReferenceTypeID.IntID() != id.HasProperty {
			continue
		}
		if ref.BrowseName.Name != "InputArguments" {
			continue
		}
		prop := srv.Node(ref.NodeID.NodeID)
		if prop == nil {
			return nil
		}
		dv := prop.Value()
		if dv == nil || dv.Value == nil {
			return nil
		}
		eos, ok := dv.Value.Value().([]*ua.ExtensionObject)
		if !ok {
			return nil
		}
		args := make([]*ua.Argument, 0, len(eos))
		for _, eo := range eos {
			if eo == nil {
				continue
			}
			if a, ok := eo.Value.(*ua.Argument); ok {
				args = append(args, a)
			}
		}
		return args
	}
	return nil
}

// variantMatchesArgument reports whether v is compatible with the declared
// Argument DataType / ValueRank for data types in namespace 0. A subtype of
// a built-in type (IntegerId, Duration, UtcTime, ...) takes the encoding of
// the built-in type it derives from; BaseDataType and the abstract types
// below it accept any value.
func variantMatchesArgument(srv *Server, v *ua.Variant, arg *ua.Argument) bool {
	if arg == nil || arg.DataType == nil {
		return true
	}
	// Built-in DataType NodeIDs in ns=0 use the TypeID numeric identifier.
	if arg.DataType.Namespace() != 0 {
		return true // cannot validate custom types here
	}
	want, ok := builtinTypeOf(srv, arg.DataType)
	if !ok {
		return true
	}
	if v == nil || v.Type() == ua.TypeIDNull {
		// An empty Variant is a null value, which applications "shall not"
		// tell from the null of a DataType (OPC 10000-6 §5.1.9): it is a
		// value of an array, whose default is null and the same as empty
		// (§5.1.2, §5.1.11), and of a nullable built-in type (Table 1), and
		// the Method takes it; for the others it is the wrong type.
		return arg.ValueRank != -1 || nullableBuiltin(want)
	}
	if v.Type() != want {
		return false
	}
	// ValueRank -1 = scalar; 1 = one-dimensional array (possibly empty).
	switch arg.ValueRank {
	case -1:
		return !v.IsArray()
	case 1:
		return v.IsArray()
	default:
		return true
	}
}

// nullableBuiltin reports whether a built-in type has a null value: the
// Nullable column of OPC 10000-6 §5.1.2 Table 1 is No for Boolean, the
// integer and floating-point types and StatusCode only.
func nullableBuiltin(t ua.TypeID) bool {
	switch t {
	case ua.TypeIDBoolean, ua.TypeIDSByte, ua.TypeIDByte, ua.TypeIDInt16, ua.TypeIDUint16,
		ua.TypeIDInt32, ua.TypeIDUint32, ua.TypeIDInt64, ua.TypeIDUint64,
		ua.TypeIDFloat, ua.TypeIDDouble, ua.TypeIDStatusCode:
		return false
	case ua.TypeIDNull, ua.TypeIDString, ua.TypeIDDateTime, ua.TypeIDGUID, ua.TypeIDByteString,
		ua.TypeIDXMLElement, ua.TypeIDNodeID, ua.TypeIDExpandedNodeID, ua.TypeIDQualifiedName,
		ua.TypeIDLocalizedText, ua.TypeIDExtensionObject, ua.TypeIDDataValue, ua.TypeIDVariant,
		ua.TypeIDDiagnosticInfo:
		return true
	}
	return true
}

// builtinTypeOf returns the built-in type a namespace 0 DataType is encoded
// as: the type itself or the built-in type it is a subtype of. It returns
// false for BaseDataType, for the abstract types below it that are not
// subtypes of a built-in type (Number, Integer, Enumeration) and for
// unknown types. The standard type tree does not change, so the results
// are cached. Two Byte and Four Byte are DataEncodings of a NUMERIC
// NodeId (OPC 10000-6 §5.2.2.9, Tables 17, 19 and 20), the ones a NodeSet
// or a decoder gives the DataTypes of namespace 0, and are the same type.
func builtinTypeOf(srv *Server, dt *ua.NodeID) (ua.TypeID, bool) {
	if dt == nil || dt.Namespace() != 0 {
		return 0, false
	}
	switch dt.Type() {
	case ua.NodeIDTypeTwoByte, ua.NodeIDTypeFourByte, ua.NodeIDTypeNumeric:
	default:
		return 0, false
	}
	n := dt.IntID()
	if n == id.BaseDataType {
		return 0, false
	}
	if n >= 1 && n <= id.DiagnosticInfo {
		return ua.TypeID(n), true
	}
	if t, ok := builtinTypeCache.Load(n); ok {
		return t.(ua.TypeID), t.(ua.TypeID) != 0
	}
	if srv == nil || srv.Node(dt) == nil {
		return 0, false
	}
	var found ua.TypeID
	for b := uint32(1); b <= id.DiagnosticInfo; b++ {
		if b != id.BaseDataType && srv.isSubtypeOf(dt, ua.NewNumericNodeID(0, b)) {
			found = ua.TypeID(b)
			break
		}
	}
	builtinTypeCache.Store(n, found)
	return found, found != 0
}

// builtinTypeCache maps namespace 0 DataType ids to their built-in type
// (0: none).
var builtinTypeCache sync.Map
