// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// pubsubConfig is the PubSub configuration given with WithPubSub.
type pubsubConfig struct {
	cfg  *ua.PubSubConfigurationDataType
	opts []pubsub.Option
}

// pubsubState is the PubSub runtime of a server and its information model.
type pubsubState struct {
	once sync.Once
	rt   *pubsub.PubSub
	err  error

	// mu guards the information model below.
	mu    sync.Mutex
	model *pubsubModel

	// txn serialises the changes of the PubSub configuration that read it
	// and then change it (CloseAndUpdate, UpdatePubSubConfiguration,
	// Revert) with the PubSub Methods that change it and with
	// ChangePubSubConfiguration, so that none of them is lost in between
	// (Part 14 §9.1.2: the mechanisms coordinate access to the
	// configuration, delaying rather than failing parallel access).
	txn sync.Mutex
	// hook follows the changes made in txn (SetPubSubConfigurationHook).
	hook atomic.Pointer[pubsubHookBox]
	// owner keeps components out of the store (SetPubSubComponentOwner).
	owner atomic.Pointer[pubsubOwnerBox]
	// top are the top-level fields of the configuration, replaced in txn.
	top atomic.Pointer[pubsubTop]
	// version is the ConfigurationVersion of the configuration, 0 before there
	// is one, written in txn.
	version atomic.Uint32
	// sks is the service of EnableSecurityKeyService, until it is closed.
	sks atomic.Pointer[SecurityKeyService]
	// restored: the configuration of WithPubSubStore was restored; under
	// txn.
	restored bool
	// stored is what the store of WithPubSubStore holds; under txn.
	stored storedPubSub
	// change is the one in progress.
	change *pubsub.Change
	// unsettled: the store may hold a configuration that the runtime undid.
	// broken: a change could not be undone. Under txn, as owed and wait.
	// settling settles later, wait after the last time, until the server is
	// closed.
	unsettled, broken bool
	// owed tell whether the durable records of a hook are settled.
	owed []func() bool
	wait time.Duration
	// holds counts those of HoldPubSubConfiguration.
	holds int
	// reserved are the GroupVersions of the restored WriterGroups, until the
	// runtime starts.
	reserved map[[2]string]storedVersion
	settling atomic.Pointer[time.Timer]
	closed   atomic.Bool

	evMu   sync.Mutex
	evSubs map[*pubsubEventSub]struct{}
}

// WithPubSub makes the server a PubSub publisher and subscriber (Part 14):
// it runs a PubSub runtime for cfg, started and stopped with the server, and
// publishes the PublishSubscribe information model below the Server object
// (i=14443), with the methods that let clients configure it (AddConnection,
// AddWriterGroup, ...).
//
// cfg may be nil for an empty, enabled runtime that clients configure. The
// runtime reads published variables from the address space and writes the
// target variables of readers to it, and the targets of its
// PublishedActionMethods call the Methods of the address space; opts can
// replace these sources and add handlers and key sources. The runtime is available with [Server.PubSub].
func WithPubSub(cfg *ua.PubSubConfigurationDataType, opts ...pubsub.Option) Option {
	return func(c *serverConfig) error {
		if cfg != nil {
			if err := pubsub.Validate(cfg); err != nil {
				return fmt.Errorf("server: WithPubSub: %w", err)
			}
		}
		c.pubsub = &pubsubConfig{cfg: cfg, opts: opts}
		return nil
	}
}

// PubSubAuthorizer decides whether the caller of a PubSub configuration
// method (AddConnection, RemoveGroup, Enable, ...) may call it. method is
// the BrowseName of the method. It returns Good to allow the call or the
// Bad status to answer it with.
type PubSubAuthorizer func(ctx context.Context, caller *MethodCaller, method string) ua.StatusCode

// WithPubSubAuthorizer restricts the PubSub configuration methods. They have
// the RolePermissions of AddConnection in the standard NodeSet, which grant
// Call to ConfigureAdmin: a session needs that Role ([WithRoleMapper],
// [WithRoleManagement]) and the AccessController (CheckCall) to allow the call.
// The authorizer decides about the calls that these allow.
//
// Whatever the authorizer, a session that configures a reader must be
// allowed to write its TargetVariables (CheckWrite and AccessLevel for the
// Value, CheckWrite and WriteMask for other Attributes), and one that adds
// published variables must be allowed to read them (CheckRead):
// Bad_UserAccessDenied, Bad_NotWritable otherwise. The runtime writes a
// target Attribute other than the Value only where its WriteMask allows it.
func WithPubSubAuthorizer(a PubSubAuthorizer) Option {
	return func(c *serverConfig) error {
		c.pubsubAuth = a
		return nil
	}
}

// PubSub returns the PubSub runtime of the server, nil if the server was
// created without [WithPubSub]. Components added to it, before or after
// Start, appear in the information model.
//
// Calls on the runtime itself are outside the PubSub transaction of the
// server: a change made through them while a CloseAndUpdate (Part 14
// §9.1.3.7.6) or [Server.UpdatePubSubConfiguration] runs can be lost to it,
// or put back by it. Code that changes the configuration while clients may
// update it makes the change through [Server.ChangePubSubConfiguration].
// Reading the runtime needs no transaction.
func (s *Server) PubSub() *pubsub.PubSub {
	if s.cfg.pubsub == nil {
		return nil
	}
	s.ps.once.Do(func() {
		opts := []pubsub.Option{
			pubsub.WithLogger(s.cfg.logger),
			pubsub.WithDataSource(serverDataSource{s}),
			pubsub.WithTargetWriter(serverTargetWriter{s}),
			pubsub.WithEventSource(serverEventSource{s}),
			pubsub.WithEventHandler(s.onPubSubEvent),
			pubsub.WithActionMethodCaller(s.callActionMethod),
			pubsub.WithNamespaceArray(s.namespaceURIs),
		}
		if k := s.cfg.keyCredentials; k != nil {
			opts = append(opts, pubsub.WithKeyCredentials(s.KeyCredentials))
		}
		s.ps.rt, s.ps.err = pubsub.New(s.cfg.pubsub.cfg, append(opts, s.cfg.pubsub.opts...)...)
	})
	return s.ps.rt
}

// callActionMethod calls a Method of the address space for the target of
// a PublishedActionMethod, like the Call service does but without a
// session: the request was authorized by the security of the writer group.
// The handler finds no MethodCaller in its context;
// pubsub.ActionInvocationFrom tells the request it serves. The Executable and
// UserExecutable Attributes (Part 3 §5.7) and the Guards, which get no session,
// decide about it as about any call.
func (s *Server) callActionMethod(ctx context.Context, objectID, methodID *ua.NodeID, inputs []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if st := s.executable(s.calledMethods(objectID, methodID)); st != ua.StatusOK {
		return nil, st
	}
	st, done := s.guardCall(ctx, nil, objectID, methodID)
	defer done()
	if st != ua.StatusOK {
		return nil, st
	}
	res := (&MethodService{srv: s}).callMethod(ctx, &ua.CallMethodRequest{ObjectID: objectID, MethodID: methodID, InputArguments: inputs})
	return res.OutputArguments, res.StatusCode
}

// startPubSub builds the information model and starts the runtime.
func (s *Server) startPubSub(ctx context.Context) error {
	if s.cfg.pubsub == nil {
		return nil
	}
	rt := s.PubSub()
	if rt == nil {
		return fmt.Errorf("server: pubsub: %w", s.ps.err)
	}
	if err := s.restorePubSub(); err != nil {
		return err
	}
	if err := s.buildPubSubModel(); err != nil {
		return err
	}
	s.publishRestored(ctx)
	return rt.Start(ctx)
}

func (s *Server) closePubSub() {
	if s.cfg.pubsub == nil || s.ps.rt == nil {
		return
	}
	s.ps.closed.Store(true)
	if t := s.ps.settling.Load(); t != nil {
		t.Stop()
	}
	_ = s.ps.rt.Close()
}

// serverDataSource reads published variables from the address space.
type serverDataSource struct{ s *Server }

func (d serverDataSource) ReadPublishedData(_ context.Context, vars []*ua.PublishedVariableDataType) []*ua.DataValue {
	out := make([]*ua.DataValue, len(vars))
	for i, v := range vars {
		out[i] = d.s.readPublished(v)
	}
	return out
}

func badValue(sc ua.StatusCode) *ua.DataValue {
	return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: sc}
}

func (s *Server) readPublished(v *ua.PublishedVariableDataType) *ua.DataValue {
	if v == nil || v.PublishedVariable == nil {
		return badValue(ua.StatusBadNodeIDUnknown)
	}
	ns, err := s.Namespace(int(v.PublishedVariable.Namespace()))
	if err != nil {
		return badValue(ua.StatusBadNodeIDUnknown)
	}
	attr := v.AttributeID
	if attr == 0 {
		attr = ua.AttributeIDValue
	}
	dv := ns.Attribute(v.PublishedVariable, attr)
	if dv == nil {
		return badValue(ua.StatusBadNodeIDUnknown)
	}
	cp := *dv
	// The value is known to be accurate now (Part 4 §7.11.4), as a Read
	// stamps it (ua.ApplyTimestampsToReturn).
	if attr == ua.AttributeIDValue && cp.ServerTimestamp.IsZero() {
		cp.ServerTimestamp = time.Now().UTC()
		cp.EncodingMask |= ua.DataValueServerTimestamp
	}
	if v.IndexRange != "" {
		return rangeOf(&cp, v.IndexRange)
	}
	return &cp
}

// FieldMetaData implements pubsub.FieldMetaDataResolver from the DataType,
// ValueRank and ArrayDimensions of the published variable and its
// MaxStringLength Property (Part 14 §6.2.3.2.4).
func (d serverDataSource) FieldMetaData(v *ua.PublishedVariableDataType) *ua.FieldMetaData {
	n := d.s.Node(v.PublishedVariable)
	if n == nil || (v.AttributeID != 0 && v.AttributeID != ua.AttributeIDValue) {
		return nil
	}
	f := &ua.FieldMetaData{Name: n.BrowseName().Name, ValueRank: -1, Description: &ua.LocalizedText{}}
	ns, err := d.s.Namespace(int(v.PublishedVariable.Namespace()))
	if err != nil {
		return nil
	}
	if dv := ns.Attribute(v.PublishedVariable, ua.AttributeIDDataType); dv != nil && dv.Value != nil {
		switch x := dv.Value.Value().(type) {
		case *ua.NodeID:
			f.DataType = x
		case *ua.ExpandedNodeID:
			f.DataType = x.NodeID
		}
	}
	if f.DataType == nil {
		f.DataType = ua.NewNumericNodeID(0, id.BaseDataType)
	}
	if dv := ns.Attribute(v.PublishedVariable, ua.AttributeIDValueRank); dv != nil && dv.Value != nil {
		if vr, ok := dv.Value.Value().(int32); ok {
			f.ValueRank = vr
		}
	} else if val := n.Value(); val != nil && val.Value != nil && val.Value.IsArray() {
		f.ValueRank = 1
	}
	if v.IndexRange != "" && f.ValueRank >= 1 {
		// A range of an array is still an array, a single element is not
		// known here: leave the rank of the variable.
		f.ValueRank = 1
	}
	if dv := ns.Attribute(v.PublishedVariable, ua.AttributeIDArrayDimensions); v.IndexRange == "" && dv != nil && dv.Value != nil {
		// Dimensions of any length (0) say nothing.
		if dims, ok := dv.Value.Value().([]uint32); ok && int(f.ValueRank) == len(dims) && !slices.Contains(dims, 0) {
			f.ArrayDimensions = slices.Clone(dims)
		}
	}
	f.BuiltInType = d.s.builtinType(f.DataType)
	switch ua.TypeID(f.BuiltInType) {
	case ua.TypeIDString, ua.TypeIDByteString, ua.TypeIDLocalizedText:
		if p := n.property("MaxStringLength"); p != nil {
			if dv := p.Value(); dv != nil && dv.Value != nil {
				f.MaxStringLength, _ = dv.Value.Value().(uint32)
			}
		}
	default:
		// "If the dataType field is not a String, LocalizedText or
		// ByteString the value shall be 0."
	}
	return f
}

// builtinType returns the built-in type a DataType is encoded with: itself
// for the built-in types, Int32 for enumerations, ExtensionObject for
// structures, else the built-in type of its supertype.
func (s *Server) builtinType(dt *ua.NodeID) uint8 {
	for range 32 {
		if dt == nil {
			break
		}
		if dt.Namespace() == 0 {
			switch n := dt.IntID(); {
			case n == id.Enumeration:
				return uint8(ua.TypeIDInt32)
			case n >= 1 && n <= 25:
				return uint8(n)
			}
		}
		dt = s.superType(dt)
	}
	return uint8(ua.TypeIDVariant)
}

// superType returns the supertype of a type node (the source of its inverse
// HasSubtype reference).
func (s *Server) superType(t *ua.NodeID) *ua.NodeID {
	n := s.Node(t)
	if n == nil {
		return nil
	}
	for _, r := range n.refsSnapshot() {
		if r != nil && !r.IsForward && r.ReferenceTypeID != nil && standardID(r.ReferenceTypeID) == id.HasSubtype && r.NodeID != nil {
			return r.NodeID.NodeID
		}
	}
	return nil
}

// serverTargetWriter writes received fields to target variables.
type serverTargetWriter struct{ s *Server }

func (w serverTargetWriter) WriteTargets(_ context.Context, writes []pubsub.TargetWrite) []error {
	errs := make([]error, len(writes))
	for i, tw := range writes {
		if sc := w.s.writeTarget(tw.Target, tw.Value); sc != ua.StatusOK {
			errs[i] = fmt.Errorf("server: write %v: %w", tw.Target.TargetNodeID, sc)
		}
	}
	return errs
}

func (s *Server) writeTarget(t *ua.FieldTargetDataType, dv *ua.DataValue) ua.StatusCode {
	if t == nil || t.TargetNodeID == nil || dv == nil {
		return ua.StatusBadNodeIDUnknown
	}
	ns, err := s.Namespace(int(t.TargetNodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	attr := t.AttributeID
	if attr == 0 {
		attr = ua.AttributeIDValue
	}
	cp := *dv
	if t.WriteIndexRange != "" {
		// As by the Write service: "Bad_IndexRangeInvalid is only used for
		// invalid syntax of the NumericRange. All other invalid requests with
		// a valid syntax shall result in Bad_IndexRangeNoData" (Part 4 §7.27).
		if _, err := ua.ParseNumericRanges(t.WriteIndexRange); err != nil {
			return ua.StatusBadIndexRangeInvalid
		}
		if attr != ua.AttributeIDValue {
			return ua.StatusBadWriteNotSupported // Part 4 §5.11.4.2
		}
		cur := ns.Attribute(t.TargetNodeID, ua.AttributeIDValue)
		switch {
		case cur != nil && cur.Status == ua.StatusBadNodeIDUnknown:
			return cur.Status
		case cur == nil || cur.Value == nil || isBad(cur.Status):
			return ua.StatusBadIndexRangeNoData
		}
		merged, sc := ua.MergeVariantWrite(cur.Value, t.WriteIndexRange, cp.Value)
		if sc != ua.StatusOK {
			return sc
		}
		cp.Value = merged
	}
	cp.UpdateMask()
	// An Attribute other than the Value is written as by the Write service:
	// only where the WriteMask allows it, with a value of its DataType
	// (Part 3 §5.2.7, Part 4 §5.11.4). The Value is governed by AccessLevel,
	// which NodeNameSpace.SetAttribute checks.
	if attr != ua.AttributeIDValue {
		if st := checkAttributeWrite(ns, t.TargetNodeID, attr, &cp); st != ua.StatusOK {
			return st
		}
	}
	return ns.SetAttribute(t.TargetNodeID, attr, &cp)
}

// WriteMirror implements pubsub.MirrorWriter: the DataSet is mirrored in
// variables below an object named ParentNodeName in the SubscribedDataSet
// of the reader.
func (w serverTargetWriter) WriteMirror(_ context.Context, m *pubsub.MirrorWrite) error {
	return w.s.writeMirror(m)
}

// pubsubEventSub is a PublishedEvents subscription to the server's events.
type pubsubEventSub struct {
	events  *ua.PublishedEventsDataType
	deliver func([]*ua.Variant)
}

// serverEventSource delivers the events emitted with EmitBaseEvent.
type serverEventSource struct{ s *Server }

func (e serverEventSource) SubscribeEvents(_ context.Context, ev *ua.PublishedEventsDataType, deliver func([]*ua.Variant)) (func(), error) {
	if ev == nil || ev.EventNotifier == nil {
		return nil, errors.New("server: PublishedEvents without EventNotifier")
	}
	sub := &pubsubEventSub{events: ev, deliver: deliver}
	ps := &e.s.ps
	ps.evMu.Lock()
	if ps.evSubs == nil {
		ps.evSubs = map[*pubsubEventSub]struct{}{}
	}
	ps.evSubs[sub] = struct{}{}
	ps.evMu.Unlock()
	return func() {
		ps.evMu.Lock()
		delete(ps.evSubs, sub)
		ps.evMu.Unlock()
	}, nil
}

// forwardPubSubEvent hands an event emitted on a node to the PublishedEvents
// whose EventNotifier is that node and whose filter it passes.
func (s *Server) forwardPubSubEvent(nodeID *ua.NodeID, event *BaseEvent) {
	if nodeID == nil || event == nil {
		return
	}
	s.ps.evMu.Lock()
	var subs []*pubsubEventSub
	for sub := range s.ps.evSubs {
		if sub.events.EventNotifier.Equal(nodeID) {
			subs = append(subs, sub)
		}
	}
	s.ps.evMu.Unlock()
	for _, sub := range subs {
		if f := sub.events.Filter; f != nil && len(f.Elements) > 0 && !s.evalEventFilter(event, f) {
			continue
		}
		sub.deliver(s.selectEventFields(event, sub.events.SelectedFields))
	}
}
