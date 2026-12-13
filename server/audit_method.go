// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"reflect"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/ua"
)

// The audit events of Method calls (Part 4 §6.5.9): a Method that "modifies
// the AddressSpace, writes a value or modifies the state of the system"
// reports one "for both successful and failed service invocations". A call
// that the Call service refuses before the Method runs is a failed one: the
// Methods with audit events register what to report for it.

// RefusedCallReport reports the audit event of a call that the Call service
// refused with status before the handler of the Method ran. args are the
// arguments of the client, whose number and types may be wrong: a Method
// with a secret argument must not report any of them by its position. There
// are at most 64 of them, and one of more than 4096 bytes is null.
type RefusedCallReport func(ctx context.Context, objectID, methodID *ua.NodeID, args []*ua.Variant, status ua.StatusCode)

// AuditRefusedCalls makes report report, with auditing on ([WithAuditing]),
// each call of the Method methodID of the Object objectID that the Call
// service refuses before its handler runs: by the [AccessController], the
// AccessRestrictions, a [Guard], or for the number or type of its arguments.
// It is for an application whose handler reports an audit event of its own
// ([Server.ReportAuditEvent]). It holds until another handler of the Method
// is registered or report is nil; call it after registering the handler.
func (s *Server) AuditRefusedCalls(objectID, methodID *ua.NodeID, report RefusedCallReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if report == nil {
		delete(s.refusedCalls, methodKey(objectID, methodID))
		return
	}
	s.refusedCalls[methodKey(objectID, methodID)] = report
}

// ObserveRefusedCalls makes report learn of the calls [Server.AuditRefusedCalls]
// is for, whether auditing is on or not, for an application that keeps a log of
// its own of the calls of a Method (the LogRecords of OPC 10000-26). It gets
// those of a Session only: a request without one, or that the server refuses as
// a whole, is not seen. report must bound what it keeps, as any Session may
// cause it, also one that may not call the Method. It holds until another
// handler of the Method is registered or report is nil; call it after
// registering the handler.
func (s *Server) ObserveRefusedCalls(objectID, methodID *ua.NodeID, report RefusedCallReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if report == nil {
		delete(s.refusedObservers, methodKey(objectID, methodID))
		return
	}
	s.refusedObservers[methodKey(objectID, methodID)] = report
}

// RegisterAuditedMethod is RegisterSerialMethod for a Method that modifies
// the AddressSpace, writes a value or modifies the state of the system: with
// auditing on ([WithAuditing]) each call reports an
// AuditUpdateMethodEventType event (Part 4 §6.5.9, Part 5 §6.4.27), also one
// that the Call service refuses before the handler runs. The event has the
// arguments of the call; redact, when it is not nil, returns them without
// their secrets (passwords, keys). It gets a copy, which it may change, also
// of the arguments of a refused call, whose number and types may be wrong.
func (s *Server) RegisterAuditedMethod(objectID, methodID *ua.NodeID, handler MethodHandler, redact func(args []*ua.Variant) []*ua.Variant) {
	s.registerAuditedMethod(objectID, methodID, handler, redact, methodSerial)
}

// registerAuditedModuleMethod is RegisterAuditedMethod for a Method of a
// module of this package (registerModuleMethod).
func (s *Server) registerAuditedModuleMethod(objectID, methodID *ua.NodeID, handler MethodHandler, redact func(args []*ua.Variant) []*ua.Variant) {
	s.registerAuditedMethod(objectID, methodID, handler, redact, methodModule)
}

func (s *Server) registerAuditedMethod(objectID, methodID *ua.NodeID, handler MethodHandler, redact func(args []*ua.Variant) []*ua.Variant, kind methodKind) {
	report := func(ctx context.Context, object, method *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) {
		if !s.auditing.Load() {
			return
		}
		if redact != nil {
			args = redact(append([]*ua.Variant(nil), args...))
		}
		s.emitMethodAudit(ctx, id.AuditUpdateMethodEventType, s.methodName(ctx, method), object, method, "", args, out, sc, nil, nil)
	}
	s.registerMethod(objectID, methodID, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		out, sc := handler(ctx, object, method, args)
		report(ctx, object, method, args, out, sc)
		return out, sc
	}, kind)
	s.AuditRefusedCalls(objectID, methodID, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
		report(ctx, object, method, args, nil, sc)
	})
}

// methodName is the name of the Method nid in the Message of its events. A
// NameSpace of the application is asked without the lock of the request of
// ctx.
func (s *Server) methodName(ctx context.Context, nid *ua.NodeID) string {
	if n := s.nodeIn(ctx, nid); n != nil {
		return n.BrowseName().Name
	}
	return nid.String()
}

// refuseCall is the result of the call m that is refused with res before its
// handler runs.
func (s *Server) refuseCall(ctx context.Context, m *ua.CallMethodRequest, res *ua.CallMethodResult) *ua.CallMethodResult {
	if m.ObjectID == nil || m.MethodID == nil {
		return res
	}
	key := methodKey(m.ObjectID, m.MethodID)
	s.mu.Lock()
	audit, observe := s.refusedCalls[key], s.refusedObservers[key]
	s.mu.Unlock()
	if audit == nil && observe == nil {
		return res
	}
	args := boundedArguments(m.InputArguments)
	if audit != nil && s.auditing.Load() {
		audit(ctx, m.ObjectID, m.MethodID, args, res.StatusCode)
	}
	if mc, ok := callerOf(ctx); observe != nil && ok && mc.SessionID != nil {
		observe(ctx, m.ObjectID, m.MethodID, args, res.StatusCode)
	}
	return res
}

// auditCallFault reports the audit event of a Call request that the server
// refused as a whole with st, which is a failed invocation of each of its
// Methods (Part 4 §6.5.9). There is one event for the request, as for a Write
// (library interpretation: a client without a Session gets no more of them
// than it sends requests), without the arguments. Its SourceNode is "the
// Object that the Method resides on" (Part 5 §6.4.27) for a request with one
// Method, else the Server object, with a null MethodId.
func (s *Server) auditCallFault(sess *session, r *ua.CallRequest, st ua.StatusCode) {
	if len(r.MethodsToCall) == 0 || !s.auditing.Load() {
		return // no Method was invoked
	}
	var object, method *ua.NodeID
	if m := r.MethodsToCall[0]; len(r.MethodsToCall) == 1 && m != nil {
		object, method = m.ObjectID, m.MethodID
	}
	ev := s.changeAuditEvent(id.AuditUpdateMethodEventType, sourceCall, object, "Call"+failure(st), false, sess, r.RequestHeader)
	ev.Fields["MethodId"] = ua.MustVariant(method)
	ev.Fields["StatusCodeId"] = ua.MustVariant(st)
	ev.Fields["InputArguments"] = ua.MustVariant([]*ua.Variant{})
	ev.Fields["OutputArguments"] = ua.MustVariant([]*ua.Variant{})
	s.emitAudit(ev)
}

// withoutArguments returns a null value for each of args.
func withoutArguments(args []*ua.Variant) []*ua.Variant {
	out := make([]*ua.Variant, len(args))
	for i := range out {
		out[i] = ua.MustVariant(nil)
	}
	return out
}

// withoutSecretProperties returns args with a null value for each that has a
// KeyValuePair whose key names a secret (isSecretProperty), a URL with a password, or a structure
// the server cannot look into.
func withoutSecretProperties(args []*ua.Variant) []*ua.Variant {
	for i, a := range args {
		if hasSecretProperty(reflect.ValueOf(a)) || credentials.In(a) {
			args[i] = ua.MustVariant(nil)
		}
	}
	return args
}

func hasSecretProperty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return false
		}
		switch x := v.Interface().(type) {
		case *ua.Variant:
			return hasSecretProperty(reflect.ValueOf(x.Value()))
		case *ua.ExtensionObject:
			if x.Value == nil {
				return len(x.RawBody) > 0
			}
			return hasSecretProperty(reflect.ValueOf(x.Value))
		case *ua.KeyValuePair:
			if x.Key != nil && isSecretProperty(x.Key.Name) {
				return true
			}
			return hasSecretProperty(reflect.ValueOf(x.Value))
		}
		return hasSecretProperty(v.Elem())
	case reflect.Slice:
		for i := range v.Len() {
			if hasSecretProperty(v.Index(i)) {
				return true
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && hasSecretProperty(v.Field(i)) {
				return true
			}
		}
	default:
	}
	return false
}
