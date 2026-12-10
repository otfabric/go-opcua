// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// MethodHandler is the callback signature for server-side method implementations.
//
// Register handlers with [Server.RegisterMethod]. The handler receives the
// object and method NodeIDs along with the input arguments, and returns
// output arguments and a status code. The call service has checked args against
// the InputArguments Property of the Method; with optional input arguments
// (HasOptionalInputArgumentDescription References of the Method) the client may
// have left out the last ones (OPC 10000-4 §5.12.2.2), so check len(args).
type MethodHandler func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// MethodService implements the Method Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12
type MethodService struct {
	srv *Server
}

// Call implements the OPC UA Call service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12.2
func (s *MethodService) Call(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.CallRequest](r)
	if err != nil {
		return nil, err
	}

	results := make([]*ua.CallMethodResult, len(req.MethodsToCall))

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	// Application code that ends the goroutine (runtime.Goexit) ends the
	// Call at the method it was called for: the methods before it keep
	// their results, that one and the rest are Bad_InternalError. That one is
	// reported as a call refused with Bad_InternalError; the rest were not
	// called.
	ran := 0
	defer func() {
		if ran < len(results) {
			if m := req.MethodsToCall[ran]; m != nil {
				s.srv.refuseCall(ctx, s.srv.instanceMethod(m), &ua.CallMethodResult{StatusCode: ua.StatusBadInternalError})
			}
			for i := ran; i < len(results); i++ {
				results[i] = &ua.CallMethodResult{StatusCode: ua.StatusBadInternalError}
			}
			answerOnExit(ctx, callResponse(req, results))
		}
	}()
	for i, m := range req.MethodsToCall {
		results[i] = s.callOne(ctx, sess, sc, req.RequestHeader, m)
		ran++
	}
	return callResponse(req, results), nil
}

// callOne is one method of a Call. A panic of application code (an
// AccessController, a Guard, a handler) fails that method with
// Bad_InternalError, reported as a call refused with it (RefusedCallReport);
// the others go on.
func (s *MethodService) callOne(ctx context.Context, sess *session, sc *uasc.SecureChannel, hdr *ua.RequestHeader, m *ua.CallMethodRequest) (res *ua.CallMethodResult) {
	mctx := ctx
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.srv.cfg.logger, "calling a method", r, "method_id", m.MethodID)
			res = s.srv.refuseCall(mctx, m, &ua.CallMethodResult{StatusCode: ua.StatusBadInternalError})
		}
	}()
	m = s.srv.instanceMethod(m)
	// A decision that a change overtook before the handler was called is
	// made again for what is now.
	for attempt := 1; ; attempt++ {
		var done func()
		var bound decisionBinding
		var st ua.StatusCode
		mctx, done, bound, st = s.authorizeCall(ctx, sess, sc, hdr, m)
		if st != ua.StatusOK {
			return s.srv.refuseCall(mctx, m, &ua.CallMethodResult{StatusCode: st})
		}
		if res, again := s.callMethodDone(mctx, m, done, &bound, attempt < maxCallChecks); !again {
			return res
		}
	}
}

// callResponse is the response to a Call request with its results.
func callResponse(req *ua.CallRequest, results []*ua.CallMethodResult) *ua.CallResponse {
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
	}
}

// maxCallChecks is how often a call is authorized again because the Roles of the
// session changed meanwhile.
const maxCallChecks = 4

// authorizeCall authorizes the call m by sess over sc. It returns the context of
// the handler, whose MethodCaller has the Roles that the session has now, and done,
// which tells the OperationGuards that the call is over. The AccessController is
// asked while other requests are handled: a call by a session that was closed
// meanwhile is refused, and one whose Roles changed is authorized again.
func (s *MethodService) authorizeCall(ctx context.Context, sess *session, sc *uasc.SecureChannel, hdr *ua.RequestHeader, m *ua.CallMethodRequest) (context.Context, func(), decisionBinding, ua.StatusCode) {
	var mctx context.Context
	for range maxCallChecks {
		// The decisions hold for the session, its user and Roles, the
		// permissions and the Object and Method Nodes as they are now.
		bound := s.srv.bindCall(sess, m.ObjectID, m.MethodID)
		mctx = s.srv.withMethodCaller(ctx, sess, sc)
		caller, _ := callerOf(mctx)
		if hdr != nil {
			caller.AuditEntryID, caller.SpanContext = hdr.AuditEntryID, spanContextOf(hdr)
		}
		if m.MethodID == nil {
			return mctx, noDone, decisionBinding{}, ua.StatusOK // refused by callMethod
		}
		var st ua.StatusCode
		ch := s.srv.requestSecurity(sess, sc)
		var pre mandated
		if s.srv.asksApplication() {
			pre = func() ua.StatusCode { return s.srv.callMandated(ch, m.ObjectID, m.MethodID) }
		}
		outside(mctx, func(ctx context.Context) {
			st = s.srv.checkCallAfter(ctx, sess, m.ObjectID, m.MethodID, pre)
		})
		if st == ua.StatusOK {
			st = s.srv.refusedBy(ctx, DecisionMandated, m.MethodID, 0, s.srv.callable(ch, m.ObjectID, m.MethodID))
		}
		if st == ua.StatusOK && mctx.Err() != nil {
			st = ua.StatusBadShutdown
		}
		done := noDone
		if st == ua.StatusOK {
			st, done = s.srv.guardCall(ctx, sess, m.ObjectID, m.MethodID)
		}
		if st != ua.StatusOK {
			return mctx, done, bound, st
		}
		switch s.srv.holds(&bound, ua.PermissionTypeCall) {
		case ua.StatusOK:
			if sess == nil {
				return mctx, done, bound, ua.StatusOK
			}
			if sameRoles(sess.currentRoles(), caller.Roles) {
				s.srv.reportAllowed(ctx, m.MethodID, 0)
				return mctx, done, bound, ua.StatusOK
			}
		case ua.StatusBadSessionClosed:
			done()
			return mctx, noDone, bound, ua.StatusBadSessionClosed
		default:
		}
		// Something the decisions were made for changed meanwhile: they are
		// made again for what is now.
		done()
	}
	return mctx, noDone, decisionBinding{}, ua.StatusBadUserAccessDenied
}

// hasCallPrivileges reports whether a CallPrivilege of the application may be
// asked for a call.
func (s *Server) hasCallPrivileges() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.callPrivileges) > 0
}

// bindCall is bindDecision for a call of methodID on objectID: the Object and
// the Method, and those of the call it stands for (callsOf).
func (s *Server) bindCall(sess *session, objectID, methodID *ua.NodeID) decisionBinding {
	if !s.asksApplication() && !s.hasCallPrivileges() {
		// Nothing of the application is asked, but application code (the
		// value of the InputArguments) may run before the handler: the call
		// is bound to the Object and the Method it was checked for.
		return s.bindDecision(sess, ua.PermissionTypeCall, objectID, methodID)
	}
	// callsOf gives the call and at most one it stands for.
	var nids []*ua.NodeID
	for _, c := range s.callsOf(objectID, methodID) {
		nids = append(nids, c.objectID, c.methodID)
	}
	return s.bindDecision(sess, ua.PermissionTypeCall, nids...)
}

// sameRoles reports whether a and b are the same Roles.
func sameRoles(a, b []*ua.NodeID) bool {
	return slices.EqualFunc(a, b, func(x, y *ua.NodeID) bool { return x.Equal(y) })
}

// callMethodDone is callBound, then done.
func (s *MethodService) callMethodDone(ctx context.Context, m *ua.CallMethodRequest, done func(), bound *decisionBinding, again bool) (*ua.CallMethodResult, bool) {
	defer done()
	return s.callBound(ctx, m, bound, again)
}

func (s *MethodService) callMethod(ctx context.Context, m *ua.CallMethodRequest) *ua.CallMethodResult {
	res, _ := s.callBound(ctx, m, &decisionBinding{}, false)
	return res
}

// callBound is callMethod of a call that bound authorized: the handler is
// called only while it holds.
func (s *MethodService) callBound(ctx context.Context, m *ua.CallMethodRequest, bound *decisionBinding, again bool) (*ua.CallMethodResult, bool) {
	if m.ObjectID == nil || m.MethodID == nil {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadMethodInvalid}, false
	}

	// Check that the object node exists.
	objNode := s.srv.Node(m.ObjectID)
	if objNode == nil {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadNodeIDUnknown}, false
	}

	// Look up the registered handler.
	s.srv.mu.Lock()
	h, ok := s.srv.methods[methodKey(m.ObjectID, m.MethodID)]
	s.srv.mu.Unlock()

	if !ok {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadMethodInvalid}, false
	}

	// Validate input arguments against the method's InputArguments property
	// when declared (IEC 62541-4 Call Service).
	if result := validateMethodInputs(s.srv, m.MethodID, m.InputArguments); result != nil {
		return s.srv.refuseCall(ctx, m, result), false
	}

	if st := s.srv.holds(bound, ua.PermissionTypeCall); st != ua.StatusOK {
		if again && st != ua.StatusBadSessionClosed {
			return nil, true
		}
		return s.srv.refuseCall(ctx, m, &ua.CallMethodResult{StatusCode: st}), false
	}
	ar := &methodargs.Results{N: len(m.InputArguments)}
	outputs, status := h(methodargs.With(ctx, ar), m.ObjectID, m.MethodID, m.InputArguments)
	// "The list shall be empty if the statusCode Severity is Bad" (OPC
	// 10000-4 §5.12.2.2, outputArguments). The inputArgumentResults are
	// those the handler gave with InvalidArguments, else empty: the list
	// "is empty unless the operation level result is Bad_InvalidArgument"
	// and then "has the same length as the inputArguments list" when
	// populated.
	if isBad(status) {
		outputs = nil
	}
	inputResults := []ua.StatusCode{}
	if status == ua.StatusBadInvalidArgument && ar.Codes != nil {
		inputResults = ar.Codes
	}
	return &ua.CallMethodResult{
		StatusCode:                   status,
		InputArgumentResults:         inputResults,
		InputArgumentDiagnosticInfos: []*ua.DiagnosticInfo{},
		OutputArguments:              outputs,
	}, false
}

// InvalidArguments is the result of a MethodHandler that refuses one or
// more of its input arguments: it returns Bad_InvalidArgument, the
// operation level result "that one or more of the input arguments are
// invalid", and makes results the inputArgumentResults of the call, which
// "contain the specific status code for each invalid argument" (OPC
// 10000-4 §5.12.2.4, Table 61). results has one StatusCode per input
// argument, in their order ("the same length as the inputArguments list",
// §5.12.2.2): Good for a valid argument, a code of Table 62
// (Bad_TypeMismatch, Bad_OutOfRange, Bad_DecodingError) for an invalid one.
// ctx is the context the handler was called with; results of another
// length are not used, and the inputArgumentResults stay empty.
//
// The Call service checks the number of arguments and their built-in type
// and ValueRank against the InputArguments Property before the handler
// runs, with the same results; a handler names what only it can check.
func InvalidArguments(ctx context.Context, results []ua.StatusCode) ua.StatusCode {
	return methodargs.Refuse(ctx, results)
}

// ArgumentStatus is the result of a MethodHandler for an error of the
// Unpack of a generated Method contract (package uamethod): for an input
// argument Unpack refuses, Bad_InvalidArgument with its StatusCode
// (Bad_TypeMismatch) in the inputArgumentResults and Good for the others
// (InvalidArguments; OPC 10000-4 §5.12.2.4, Tables 61 and 62); otherwise
// uamethod.StatusOf(err), Bad_ArgumentsMissing and Bad_TooManyArguments
// for the number of arguments. Unpack stops at the first argument it
// refuses, so one argument is named; the Call service has named every one
// of the wrong built-in type or ValueRank before the handler runs.
func ArgumentStatus(ctx context.Context, err error) ua.StatusCode {
	return methodargs.Error(ctx, err)
}

// instanceMethod returns the call of the Method of the Object when the
// MethodId of m is the InstanceDeclaration of that Method: a Method of the
// ObjectType of the Object, or of one of its supertypes, with the
// BrowseName of a Method of the Object that has a handler (Part 4
// §5.12.2.2; UA-.NETStandard calls the FileType methods of a TrustList that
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
		if r == nil || !r.IsForward || r.ReferenceTypeID == nil || standardID(r.ReferenceTypeID) != id.HasComponent || r.NodeID == nil {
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
		if r != nil && r.IsForward && r.ReferenceTypeID != nil && standardID(r.ReferenceTypeID) == id.HasComponent &&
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
// input argument, Bad_TypeMismatch (Table 62) for each wrong one. "Fewer
// arguments than the total number of input arguments defined may be passed by
// the Client when optional input arguments are defined" (§5.12.2.2).
func validateMethodInputs(srv *Server, methodID *ua.NodeID, inputs []*ua.Variant) *ua.CallMethodResult {
	expected := declaredInputArguments(srv, methodID)
	// No InputArguments property: treat as zero-argument method.
	if expected == nil {
		if len(inputs) > 0 {
			return &ua.CallMethodResult{StatusCode: ua.StatusBadTooManyArguments}
		}
		return nil
	}
	if missing := len(expected) - len(inputs); missing > 0 && missing > optionalInputArguments(srv, methodID) {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadArgumentsMissing}
	}
	if len(inputs) > len(expected) {
		return &ua.CallMethodResult{StatusCode: ua.StatusBadTooManyArguments}
	}

	results := make([]ua.StatusCode, len(inputs))
	mismatch := false
	for i, in := range inputs {
		if !variantMatchesArgument(srv, in, expected[i]) || expected[i] != nil && srv.untrimmed(expected[i].DataType, in) {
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

// optionalInputArguments returns how many of the input arguments of a Method
// are optional, those with a HasOptionalInputArgumentDescription Reference (OPC
// 10000-4 §5.12.2.2). They "shall always follow any non-optional input
// arguments in the InputArguments array" (OPC 10000-3 §5.7.3).
func optionalInputArguments(srv *Server, methodID *ua.NodeID) int {
	m := srv.Node(methodID)
	if m == nil {
		return 0
	}
	n := 0
	for _, r := range m.refsSnapshot() {
		if r != nil && r.IsForward && srv.isSubtypeOf(r.ReferenceTypeID, ua.NewNumericNodeID(0, id.HasOptionalInputArgumentDescription)) {
			n++
		}
	}
	return n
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
		if !ref.IsForward || ref.ReferenceTypeID == nil || standardID(ref.ReferenceTypeID) != id.HasProperty {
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
// Argument DataType / ValueRank. A subtype of a built-in type (IntegerId,
// Duration, UtcTime, ...) takes the encoding of the built-in type it
// derives from; BaseDataType and the abstract types below it accept any
// value. A DataType of another namespace is the built-in type of its
// supertypes in namespace 0 (argumentBuiltinType); one the address space
// does not know accepts any value.
func variantMatchesArgument(srv *Server, v *ua.Variant, arg *ua.Argument) bool {
	if arg == nil || arg.DataType == nil {
		return true
	}
	want, ok := argumentBuiltinType(srv, arg.DataType)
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
	if want == ua.TypeIDByte && v.Type() == ua.TypeIDByteString && !v.IsArray() {
		// "A ByteString is structurally the same as a one dimensional array
		// of Byte. A Server shall accept a ByteString if an array of Byte is
		// expected" (OPC 10000-4 §5.12.2.4, Table 62, Bad_TypeMismatch).
		// The ValueRanks that allow one dimension: 1, OneOrMoreDimensions
		// (0), Any (-2) and ScalarOrOneDimension (-3).
		return arg.ValueRank == 1 || arg.ValueRank == 0 || arg.ValueRank == -2 || arg.ValueRank == -3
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

// argumentBuiltinType returns the built-in type a DataType is encoded as:
// builtinTypeOf for namespace 0, and for a DataType of another namespace
// that of its first supertype in namespace 0, by the inverse HasSubtype
// References of the address space. A Structure of a companion
// specification (the ApplicationRecordDataType of the GDS) is a subtype
// of Structure (i=22) and so an ExtensionObject: "Structured DataTypes are
// represented in a Server address space as sub-types of the Structure
// DataType" and "An ExtensionObject is a container for any Structure"
// (OPC 10000-6 §5.1.8). The DataTypes of other namespaces are not cached:
// a model can be imported later.
func argumentBuiltinType(srv *Server, dt *ua.NodeID) (ua.TypeID, bool) {
	for range maxTypeDepth {
		if dt == nil || dt.Namespace() == 0 {
			return builtinTypeOf(srv, dt)
		}
		if srv == nil {
			return 0, false
		}
		dt = srv.superType(dt)
	}
	return 0, false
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
