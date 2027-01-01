// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/publisherid"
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

	// defaultPub is the default PublisherId, of the configuration the server
	// is created with: Start changes the ports of the endpoints.
	defaultPub uint64

	// mu guards the information model below.
	mu    sync.Mutex
	model *pubsubModel

	// txn serialises the changes of the PubSub configuration that read it
	// and then change it (CloseAndUpdate, UpdatePubSubConfiguration,
	// Revert) with the PubSub Methods that change it and with
	// ChangePubSubConfiguration, so that none of them is lost in between
	// (Part 14 §9.1.2: the mechanisms coordinate access to the
	// configuration, delaying rather than failing parallel access).
	txn reservation
	// hook follows the changes made in txn (SetPubSubConfigurationHook).
	hook atomic.Pointer[pubsubHookBox]
	// owner keeps components out of the store (SetPubSubComponentOwner).
	owner atomic.Pointer[pubsubOwnerBox]
	// top are the top-level fields of the configuration, replaced in txn.
	top atomic.Pointer[pubsubTop]
	// coming are those of the configuration the runtime is brought to
	// (withKeyServices), nil for top.
	coming atomic.Pointer[pubsubTop]
	// version is the ConfigurationVersion of the configuration, 0 before there
	// is one, written in txn.
	version atomic.Uint32
	// sks is the service of EnableSecurityKeyService, until it is closed.
	sks atomic.Pointer[SecurityKeyService]
	// restored: the configuration of WithPubSubStore was restored, initialized:
	// the store holds one, started: the runtime starts with it (publishRestored);
	// under txn.
	restored, initialized, started bool
	// stored is what the store of WithPubSubStore holds, with storedVersion as
	// the ConfigurationVersion; under txn.
	stored        pubsubStored
	storedVersion uint32
	// shown identifies the configuration that version is of, from the start on;
	// unnoted: it is not that of the runtime, and could not be stored. Under txn.
	// noting: there is one to be noticed.
	shown   [sha256.Size]byte
	unnoted bool
	noting  atomic.Bool
	// unsettled: the store may hold a configuration that the runtime undid.
	// broken: a change could not be undone. Under txn, as owed and wait.
	// settling settles later, wait after the last time, until the server is
	// closed.
	unsettled, broken bool
	// owed tell whether the durable records of a hook are settled.
	owed []func() bool
	wait time.Duration
	// settleSKS settles the stores of the Security Key Service, nil if they are.
	settleSKS func() error
	// holds counts those of HoldPubSubConfiguration.
	holds int
	// reserved are the GroupVersions of the restored WriterGroups, until the
	// runtime starts.
	reserved map[[2]string]storedVersion
	settling atomic.Pointer[timerStop]
	// closed: nothing is written in the background any more. background,
	// a gate of capacity 1, is held by a write in the background
	// (backgroundWrite), which checks closed in it; closePubSub waits for it
	// at most WithStoreWait: the store is called with no lock.
	closed     atomic.Bool
	background chan struct{}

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
// the BrowseName of the method. It returns ua.StatusOK to allow the call or
// the Bad status to answer it with; another status refuses it with
// Bad_UserAccessDenied. It runs before the checks of the elements and of the
// security of the channel that the server makes itself, and gets a copy of the
// caller: what it changes there is not what those checks read.
type PubSubAuthorizer func(ctx context.Context, caller *MethodCaller, method string) ua.StatusCode

// WithPubSubAuthorizer restricts the PubSub configuration methods. They have
// the RolePermissions of AddConnection in the standard NodeSet, which grant
// Call to ConfigureAdmin: a session needs that Role ([WithRoleMapper],
// [WithRoleManagement]) and the AccessController (CheckCall) to allow the call.
// The authorizer decides about the calls that these allow, but for Close of the
// PubSubConfiguration file, which releases a handle of the session. Open, Read,
// Write and CloseAndUpdate of that file need an encrypted channel, too.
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

func netInterfaces() []net.Interface {
	ifs, _ := net.Interfaces()
	return ifs
}

// defaultPublisherID is the default PublisherId of the PubSub runtime of the
// server, as Part 14 §6.2.7.1 recommends: the MAC address of one of the network
// interfaces ifs and the port of the server. Without a globally unique MAC address
// or a fixed port it is derived from the ApplicationUri, and is 0, which leaves it
// to the runtime, without an ApplicationUri.
func (s *serverConfig) defaultPublisherID(ifs []net.Interface) uint64 {
	for _, e := range slices.Concat(s.endpoints, s.wss.endpoints, s.https.endpoints) {
		u, err := url.Parse(e)
		if err != nil {
			continue
		}
		if port, _ := strconv.ParseUint(u.Port(), 10, 16); port != 0 {
			if id, ok := publisherid.FromInterfaces(ifs, uint16(port)); ok {
				return id
			}
		}
	}
	if s.applicationURI == "" {
		return 0
	}
	h := fnv.New64a()
	h.Write([]byte(s.applicationURI))
	return h.Sum64() | 1
}

// pubsubPublisherID is defaultPublisherID on this host, of a server with PubSub.
func (s *serverConfig) pubsubPublisherID() uint64 {
	if s.pubsub == nil {
		return 0
	}
	return s.defaultPublisherID(netInterfaces())
}

// PubSub returns the PubSub runtime of the server, nil if the server was
// created without [WithPubSub]. Components added to it, before or after
// Start, appear in the information model.
//
// Calls on the runtime itself are outside the PubSub transaction of the
// server: a change made through them while a CloseAndUpdate (Part 14
// §9.1.3.7.6) or [Server.UpdatePubSubConfiguration] runs can be lost to it,
// or put back by it. Code that changes the configuration while clients may
// update it makes the change through [Server.ChangePubSubConfiguration]. The
// server notices a change made through them soon after, and then gives the
// configuration another ConfigurationVersion (§9.1.3.2).
// Reading the runtime needs no transaction.
func (s *Server) PubSub() *pubsub.PubSub {
	if s.cfg.pubsub == nil {
		return nil
	}
	s.ps.once.Do(func() {
		opts := []pubsub.Option{
			pubsub.WithLogger(s.cfg.logger.Slog()),
			pubsub.WithDefaultPublisherID(s.ps.defaultPub),
			pubsub.WithDataSource(serverDataSource{s}),
			pubsub.WithTargetWriter(serverTargetWriter{s}),
			pubsub.WithEventSource(serverEventSource{s}),
			pubsub.WithEventHandler(s.onPubSubEvent),
			pubsub.WithActionMethodCaller(s.callActionMethod),
			pubsub.WithNamespaceArray(s.namespaceURIs),
			pubsub.WithDataTypeEncodings(dataTypeEncodings{s}),
		}
		if k := s.cfg.keyCredentials; k != nil {
			opts = append(opts, pubsub.WithKeyCredentials(s.KeyCredentials))
		}
		s.ps.background = make(chan struct{}, 1)
		s.ps.rt, s.ps.err = pubsub.New(s.cfg.pubsub.cfg, append(append(opts, s.cfg.pubsub.opts...),
			pubsub.WithDefaultSecurityKeyServices(s.checkedKeyServices))...)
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
	for _, c := range s.callsOf(objectID, methodID) {
		if st := s.executable(s.calledMethods(c.objectID, c.methodID)); st != ua.StatusOK {
			return nil, st
		}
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
	if err := s.publishRestored(ctx); err != nil {
		return err
	}
	return rt.Start(ctx)
}

// backgroundWrite holds background for a write in the background and returns
// its release. Only closePubSub waits for it, and holds it only briefly.
func (ps *pubsubState) backgroundWrite() func() {
	ps.background <- struct{}{}
	return func() { <-ps.background }
}

// beginPubSub begins the PubSub transaction: it waits for the change in
// progress until ctx ends, with its error, and at most WithStoreWait, with
// ErrStoreBusy. The change holds the transaction across the
// PubSubConfigurationStore, and a timeout does not end it (§9.2 of the
// design of callback isolation).
func (s *Server) beginPubSub(ctx context.Context) error {
	wctx, cancel := context.WithTimeout(ctx, s.cfg.storeWait)
	defer cancel()
	if s.ps.txn.begin(wctx) == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrStoreBusy
}

// beginPubSubCall is beginPubSub for a Method or a file of the PubSub
// information model: Bad_Timeout when ctx ended, Bad_ServerTooBusy after
// WithStoreWait.
func (s *Server) beginPubSubCall(ctx context.Context) ua.StatusCode {
	switch err := s.beginPubSub(ctx); {
	case err == nil:
		return ua.StatusOK
	case errors.Is(err, ErrStoreBusy):
		return ua.StatusBadServerTooBusy
	}
	return ua.StatusBadTimeout
}

func (s *Server) closePubSub() {
	if s.cfg.pubsub == nil || s.ps.rt == nil {
		return
	}
	s.ps.closed.Store(true)
	// What is in progress ends before, or within WithStoreWait.
	select {
	case s.ps.background <- struct{}{}:
		<-s.ps.background
	default:
		t := time.NewTimer(s.cfg.storeWait)
		select {
		case s.ps.background <- struct{}{}:
			<-s.ps.background
		case <-t.C:
			s.cfg.logger.Warn("pubsub: a write of the configuration store did not end before the close")
		}
		t.Stop()
	}
	if stop := s.ps.settling.Load(); stop != nil {
		(*stop)()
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
	ns, err := s.space(int(v.PublishedVariable.Namespace()))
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
	ns, err := d.s.space(int(v.PublishedVariable.Namespace()))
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
	// Each event asks for every item and field: no refsSnapshot.
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, r := range n.refs {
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
	ns, err := s.space(int(t.TargetNodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	attr := t.AttributeID
	if attr == 0 {
		attr = ua.AttributeIDValue
	}
	cp := *dv
	if t.WriteIndexRange != "" {
		merged, st := mergeRange(ns, t.TargetNodeID, attr, t.WriteIndexRange, cp.Value, func() *ua.DataValue {
			return ns.Attribute(t.TargetNodeID, ua.AttributeIDValue)
		})
		if st != ua.StatusOK {
			return st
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
	deliver func(fields []*ua.Variant, audit bool)
	like    likePatterns // those of the Filter
	since   uint64       // the position of the journal when it subscribed
}

// serverEventSource delivers the events emitted with EmitBaseEvent. It is a
// pubsub.AuditEventSource: the queue of the DataSetWriter keeps room for the
// audit events (OBS-R03).
type serverEventSource struct{ s *Server }

var _ pubsub.AuditEventSource = serverEventSource{}

func (e serverEventSource) SubscribeEvents(_ context.Context, ev *ua.PublishedEventsDataType, deliver func([]*ua.Variant)) (func(), error) {
	return e.subscribe(ev, func(fields []*ua.Variant, _ bool) { deliver(fields) })
}

func (e serverEventSource) SubscribeAuditEvents(_ context.Context, ev *ua.PublishedEventsDataType, deliver func([]*ua.Variant, bool)) (func(), error) {
	return e.subscribe(ev, deliver)
}

// subscribe adds a PublishedEvents subscription for deliver.
func (e serverEventSource) subscribe(ev *ua.PublishedEventsDataType, deliver func([]*ua.Variant, bool)) (func(), error) {
	if ev == nil || ev.EventNotifier == nil {
		return nil, errors.New("server: PublishedEvents without EventNotifier")
	}
	// It gets the events committed after it subscribed (model_journal.go).
	sub := &pubsubEventSub{events: ev, deliver: deliver, since: e.s.modelJournal().position()}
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
// seq is the sequence number of the record of the event in the journal.
func (s *Server) forwardPubSubEvent(seq uint64, nodeID *ua.NodeID, event *BaseEvent) {
	if nodeID == nil || event == nil {
		return
	}
	s.ps.evMu.Lock()
	var subs []*pubsubEventSub
	for sub := range s.ps.evSubs {
		if seq > sub.since && sub.events.EventNotifier.Equal(nodeID) {
			subs = append(subs, sub)
		}
	}
	s.ps.evMu.Unlock()
	for _, sub := range subs {
		s.deliverPubSubEvent(sub, event)
	}
}

// deliverPubSubEvent hands event to sub if it passes the filter. A panic is
// logged and drops the event for this one. An event that the server reports
// as an audit event goes only to a PublishedEvents that publishes audit
// events.
func (s *Server) deliverPubSubEvent(sub *pubsubEventSub, event *BaseEvent) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "delivering an event to a PublishedEvents", r)
		}
	}()
	if event.audit && !s.publishesAudit(sub.events) {
		return
	}
	if f := sub.events.Filter; f != nil && len(f.Elements) > 0 && !s.evalEventFilter(event, f, &sub.like) {
		return
	}
	sub.deliver(s.selectEventFields(event, sub.events.SelectedFields), event.isAudit())
}

// publishesAudit reports whether the filter of ev lets the AuditEventType or a
// subtype of it through: a session that configures ev needs the right to
// receive those (checkPublishedEvents), and an application that configures it
// asks for them. Of a filter narrowed to other EventTypes it is false, so an
// event that is reported as an audit event with such a type is not published.
func (s *Server) publishesAudit(ev *ua.PublishedEventsDataType) bool {
	base := eventTypeOf(ev.Filter, 0)
	if base == nil {
		return true // BaseEventType
	}
	audit := ua.NewNumericNodeID(0, id.AuditEventType)
	return s.eventTypeMatches(base, audit) || s.eventTypeMatches(audit, base)
}
