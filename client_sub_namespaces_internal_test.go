// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// movingServer is a server whose NamespaceArray a test changes, as a restart
// with another configuration does. It answers Read, CreateMonitoredItems,
// ModifyMonitoredItems and RegisterNodes itself and records them.
type movingServer struct {
	fakeTypes
	url string

	mu      sync.Mutex
	array   []string
	fail    int // the next reads of the array that fail
	arrays  int // the reads of the array
	nextID  uint32
	created []*ua.CreateMonitoredItemsRequest
	values  [][]*ua.NodeID // the nodes of the other Reads
	onArray func()         // runs once, before a read of the array is answered
	fault   bool           // the Reads of values fail
	short   bool           // CreateMonitoredItems has no results
}

const (
	uaNS    = "http://opcfoundation.org/UA/"
	localNS = "urn:test:local"
	aNS     = "urn:test:a"
	bNS     = "urn:test:b"
)

func newMovingServer(t *testing.T, array ...string) *movingServer {
	t.Helper()
	s := &movingServer{array: append([]string{uaNS, localNS}, array...)}
	srv, err := server.New(server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		// A subscription of a user can be transferred without security.
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(_, _ string) error { return nil }), server.EndPoint("localhost", 0))
	require.NoError(t, err)
	for typ, h := range map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary:                 s.read,
		id.CreateMonitoredItemsRequestEncodingDefaultBinary: s.create,
		id.ModifyMonitoredItemsRequestEncodingDefaultBinary: s.modify,
		id.RegisterNodesRequestEncodingDefaultBinary:        s.register,
	} {
		srv.RegisterHandler(typ, h)
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	s.url = fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
	return s
}

func (s *movingServer) set(array ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.array = append([]string{uaNS, localNS}, array...)
}

func (s *movingServer) read(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req := r.(*ua.ReadRequest)
	res := &ua.ReadResponse{ResponseHeader: s.header(req)}
	var nodes []*ua.NodeID
	for _, rv := range req.NodesToRead {
		dv := &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadNodeIDUnknown}
		if rv.NodeID.Equal(ua.NewNumericNodeID(0, id.ServerNamespaceArray)) {
			s.arrays++
			if s.onArray != nil {
				s.onArray()
				s.onArray = nil
			}
			if s.fail > 0 {
				s.fail--
				return nil, ua.StatusBadInternalError
			}
			dv = &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(s.array)}
		} else if ns := rv.NodeID.Namespace(); ns > 1 && int(ns) < len(s.array) {
			dv = &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(s.array[ns])}
			nodes = append(nodes, rv.NodeID)
		}
		res.Results = append(res.Results, dv)
	}
	if nodes != nil {
		if s.fault {
			return nil, ua.StatusBadInternalError
		}
		s.values = append(s.values, nodes)
	}
	return res, nil
}

func (s *movingServer) create(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req := r.(*ua.CreateMonitoredItemsRequest)
	s.created = append(s.created, req)
	res := &ua.CreateMonitoredItemsResponse{ResponseHeader: s.header(req)}
	items := req.ItemsToCreate
	if s.short {
		items = nil
	}
	for range items {
		s.nextID++
		res.Results = append(res.Results, &ua.MonitoredItemCreateResult{MonitoredItemID: s.nextID, FilterResult: ua.NewExtensionObject(nil)})
	}
	return res, nil
}

func (s *movingServer) modify(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	req := r.(*ua.ModifyMonitoredItemsRequest)
	res := &ua.ModifyMonitoredItemsResponse{ResponseHeader: s.header(req)}
	for range req.ItemsToModify {
		res.Results = append(res.Results, &ua.MonitoredItemModifyResult{FilterResult: ua.NewExtensionObject(nil)})
	}
	return res, nil
}

// register registers a node of namespace n as the numeric one 9000 of
// namespace n; the others as they are.
func (s *movingServer) register(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	req := r.(*ua.RegisterNodesRequest)
	res := &ua.RegisterNodesResponse{ResponseHeader: s.header(req)}
	for _, n := range req.NodesToRegister {
		if n.Namespace() != 0 {
			n = ua.NewNumericNodeID(n.Namespace(), 9000)
		}
		res.RegisteredNodeIDs = append(res.RegisteredNodeIDs, n)
	}
	return res, nil
}

// last returns the items the server was last asked to create, and the number
// of the requests.
func (s *movingServer) last() (int, []*ua.MonitoredItemCreateRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.created) == 0 {
		return 0, nil
	}
	return len(s.created), s.created[len(s.created)-1].ItemsToCreate
}

func (s *movingServer) client(t *testing.T, opts ...Option) *Client {
	t.Helper()
	return dynClient(t, s.url, append([]Option{AutoReconnect(true), ReconnectInterval(20 * time.Millisecond)}, opts...)...)
}

func movingSub(t *testing.T, c *Client) (*Subscription, chan *PublishNotificationData) {
	t.Helper()
	notify := make(chan *PublishNotificationData, 1024)
	sub, err := c.Subscribe(context.Background(), &SubscriptionParameters{Interval: 50 * time.Millisecond}, notify)
	require.NoError(t, err)
	return sub, notify
}

func monitorNode(t *testing.T, sub *Subscription, n *ua.NodeID) uint32 {
	t.Helper()
	res, err := sub.Monitor(context.Background(), ua.TimestampsToReturnBoth, NewMonitoredItemCreateRequestWithDefaults(n, ua.AttributeIDValue, 1))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	return res.Results[0].MonitoredItemID
}

// newSession makes the client replace its session, as after a restart of the
// server.
func newSession(t *testing.T, c *Client) {
	t.Helper()
	old := c.Session()
	c.secureChannelErrors() <- ua.StatusBadSessionIDInvalid
	require.Eventually(t, func() bool {
		s := c.Session()
		return s != nil && s != old && c.State() == Connected
	}, 20*time.Second, 5*time.Millisecond)
}

// wantNode waits until the server was asked for more than n times to create
// items, the last time the only item node.
func (s *movingServer) wantNode(t *testing.T, n int, node *ua.NodeID) {
	t.Helper()
	require.Eventually(t, func() bool {
		got, items := s.last()
		return got > n && len(items) == 1 && items[0].ItemToMonitor.NodeID.Equal(node)
	}, 20*time.Second, 5*time.Millisecond, "%v", node)
}

// The MonitoredItems of a Subscription that is created again in a new session
// whose NamespaceArray differs are those of the same namespaces (the
// ConformanceUnit Session Client Renew NodeIds), in the request of the caller
// the indexes stay, and a third session maps from the first table as well.
//
// Regression: they were created on the node that has the same identifier in
// the namespace which took the index.
func TestRenewNodeIDs(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t)
	sub, _ := movingSub(t, c)
	req := NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(2, "x"), ua.AttributeIDValue, 1)
	_, err := sub.Monitor(context.Background(), ua.TimestampsToReturnBoth, req)
	require.NoError(t, err)
	n, _ := s.last()

	s.set("urn:test:new", bNS, aNS)
	newSession(t, c)
	s.wantNode(t, n, ua.NewStringNodeID(4, "x"))
	require.Equal(t, uint16(2), req.ItemToMonitor.NodeID.Namespace())
	n, _ = s.last()

	s.set(bNS, aNS)
	newSession(t, c)
	s.wantNode(t, n, ua.NewStringNodeID(3, "x"))
}

// A Subscription that was transferred to the new session keeps its
// MonitoredItems, those of the server. Once it has to be created again, the
// indexes of the items are mapped from the table they were created with, and
// those of a filter set in the meantime from that of its request.
func TestRenewNodeIDs_Transferred(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t, AuthUsername("user", "secret"))
	ctx := context.Background()
	sub, _ := movingSub(t, c)
	item := monitorNode(t, sub, ua.NewStringNodeID(2, "x"))
	n, _ := s.last()

	s.set(bNS, aNS)
	newSession(t, c)
	got, _ := s.last()
	require.Equal(t, n, got, "the items of a transferred subscription are not created again")

	filter := ua.NewExtensionObject(&ua.AggregateFilter{
		AggregateType: ua.NewNumericNodeID(3, 7), AggregateConfiguration: &ua.AggregateConfiguration{},
	})
	_, err := sub.ModifyMonitoredItems(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemModifyRequest{
		MonitoredItemID: item, RequestedParameters: &ua.MonitoringParameters{Filter: filter},
	})
	require.NoError(t, err)

	s.set(localNS+":2", aNS, bNS)
	require.NoError(t, c.UpdateNamespaces(ctx))
	_, err = c.recreateSubscription(ctx, sub.id())
	require.NoError(t, err)
	s.wantNode(t, n, ua.NewStringNodeID(3, "x"))
	_, items := s.last()
	require.Equal(t, uint16(3), items[0].RequestedParameters.Filter.Value.(*ua.AggregateFilter).AggregateType.Namespace())

	// The AggregateType is in the namespace that was 3 when it was set, a.
	s.set(aNS)
	n, _ = s.last()
	require.NoError(t, c.UpdateNamespaces(ctx))
	_, err = c.recreateSubscription(ctx, sub.id())
	require.NoError(t, err)
	s.wantNode(t, n, ua.NewStringNodeID(2, "x"))
	_, items = s.last()
	require.Equal(t, uint16(2), items[0].RequestedParameters.Filter.Value.(*ua.AggregateFilter).AggregateType.Namespace())
}

// An item whose namespace the server no longer has is not created on another
// node: the subscription has an error, as with an item that the server refuses,
// and is tried again, with the NamespaceArray that may have the namespace by
// then.
func TestRenewNodeIDs_NamespaceGone(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t)
	sub, notify := movingSub(t, c)
	first := monitorNode(t, sub, ua.NewStringNodeID(2, "x"))
	n, _ := s.last()

	s.set(bNS)
	newSession(t, c)
	require.Eventually(t, func() bool {
		select {
		case d := <-notify:
			return errors.Is(d.Error, errors.ErrNamespaceNotFound) && errors.Is(d.Error, ua.StatusBadNodeIDUnknown)
		default:
			return false
		}
	}, 20*time.Second, time.Millisecond)
	got, _ := s.last()
	require.Equal(t, n, got, "no item is created")

	// The server has the namespace again, without a new session.
	s.set(bNS, aNS)
	s.wantNode(t, n, ua.NewStringNodeID(3, "x"))

	// An item that is gone holds up the others until it is removed.
	second := monitorNode(t, sub, ua.NewStringNodeID(3, "y"))
	monitorNode(t, sub, ua.NewStringNodeID(2, "z"))
	s.set(bNS)
	newSession(t, c)
	n, _ = s.last()
	require.Eventually(t, func() bool {
		// It may fail while the subscription is created again.
		_, err := sub.Unmonitor(context.Background(), first, second)
		return err == nil
	}, 20*time.Second, 5*time.Millisecond)
	s.wantNode(t, n, ua.NewStringNodeID(2, "z"))
}

// A NamespaceArray that cannot be read starts the recovery over: no item is
// created with the indexes of the earlier session.
func TestRenewNodeIDs_ArrayReadFails(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t)
	sub, _ := movingSub(t, c)
	monitorNode(t, sub, ua.NewStringNodeID(2, "x"))
	n, _ := s.last()

	s.set(bNS, aNS)
	s.mu.Lock()
	s.fail = 3
	s.mu.Unlock()
	newSession(t, c)
	s.wantNode(t, n, ua.NewStringNodeID(3, "x"))
	got, _ := s.last()
	require.Equal(t, n+1, got)
}

// Without the NamespaceArray the indexes stay.
func TestRenewNodeIDs_Skipped(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t, SkipNamespaceUpdate())
	sub, _ := movingSub(t, c)
	monitorNode(t, sub, ua.NewStringNodeID(2, "x"))
	n, _ := s.last()
	s.set(bNS, aNS)
	newSession(t, c)
	s.wantNode(t, n, ua.NewStringNodeID(2, "x"))
	require.Zero(t, s.arrays)
}

// A session the application replaced has a NamespaceArray that the client has
// not read: a recreation reads it, and fails if it cannot.
func TestRenewNodeIDs_SessionOfApplication(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t, AutoReconnect(false))
	ctx := context.Background()
	sub, _ := movingSub(t, c)
	monitorNode(t, sub, ua.NewStringNodeID(2, "x"))
	n, _ := s.last()

	s.set(bNS, aNS)
	session, err := c.CreateSession(ctx, c.cfg.session)
	require.NoError(t, err)
	require.NoError(t, c.ActivateSession(ctx, session))
	s.mu.Lock()
	s.fail = 1
	s.mu.Unlock()
	_, err = c.recreateSubscription(ctx, sub.id())
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	_, err = c.recreateSubscription(ctx, sub.id())
	require.NoError(t, err)
	s.wantNode(t, n, ua.NewStringNodeID(3, "x"))

	s.mu.Lock()
	s.short = true
	s.mu.Unlock()
	_, err = c.recreateSubscription(ctx, sub.id())
	require.ErrorIs(t, err, ua.StatusBadUnknownResponse)

	// The namespace is gone, and the array cannot be read to look for it.
	s.set(bNS)
	require.NoError(t, c.UpdateNamespaces(ctx))
	s.mu.Lock()
	s.fail = 1
	s.mu.Unlock()
	_, err = c.recreateSubscription(ctx, sub.id())
	require.ErrorIs(t, err, ua.StatusBadInternalError)
}

// "A Server may add entries to the namespace table": the namespace of an item
// that the cached table does not have is read before the item is created.
func TestRenewNodeIDs_AddedNamespace(t *testing.T) {
	s := newMovingServer(t, aNS)
	c := s.client(t)
	s.set(aNS, bNS)
	sub, _ := movingSub(t, c)
	monitorNode(t, sub, ua.NewStringNodeID(2, "x"))
	require.Equal(t, 1, s.arrays)
	require.Len(t, c.Namespaces(), 3)
	monitorNode(t, sub, ua.NewStringNodeID(3, "x"))
	require.Equal(t, 2, s.arrays)
	require.Equal(t, []string{uaNS, localNS, aNS, bNS}, c.Namespaces())

	// A read that fails is not the failure of the request.
	s.mu.Lock()
	s.fail = 1
	s.mu.Unlock()
	monitorNode(t, sub, ua.NewStringNodeID(9, "x"))
}

// A registered NodeId is "only guaranteed to be valid within the current
// Session" (Part 4 §5.9.5.1): the item is created again with the NodeId that
// was registered.
//
// Regression: it was created with the registered one.
func TestRenewNodeIDs_Registered(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t)
	ctx := context.Background()
	x := ua.NewStringNodeID(2, "x")
	reg, err := c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: []*ua.NodeID{x, ua.NewNumericNodeID(0, 2258), ua.NewStringNodeID(3, "y")}})
	require.NoError(t, err)
	require.Len(t, c.registered, 2)
	alias := reg.RegisteredNodeIDs[0]
	require.Equal(t, ua.NewNumericNodeID(2, 9000).String(), alias.String())

	sub, _ := movingSub(t, c)
	monitorNode(t, sub, alias)
	n, items := s.last()
	require.True(t, items[0].ItemToMonitor.NodeID.Equal(alias))

	_, err = c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: reg.RegisteredNodeIDs[2:]})
	require.NoError(t, err)
	require.Len(t, c.registered, 1)

	s.set(bNS, aNS)
	newSession(t, c)
	s.wantNode(t, n, ua.NewStringNodeID(3, "x"))

	// Registered in the session before: the NodeId is what it is.
	require.Equal(t, alias, c.lasting(NewMonitoredItemCreateRequestWithDefaults(alias, ua.AttributeIDValue, 1)).ItemToMonitor.NodeID)
	noItem := &ua.MonitoredItemCreateRequest{}
	require.Same(t, noItem, c.lasting(noItem))
	_, err = c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: []*ua.NodeID{ua.NewNumericNodeID(0, 2258)}})
	require.NoError(t, err)
	require.Empty(t, c.registered)

	require.NoError(t, c.Close(ctx))
	_, err = c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: []*ua.NodeID{x}})
	require.Error(t, err)
	_, err = c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: []*ua.NodeID{x}})
	require.Error(t, err)
}

// The parts of a MonitoredItem that have a NamespaceIndex.
func TestMapItem(t *testing.T) {
	from := []string{uaNS, localNS, aNS, bNS}
	to := []string{uaNS, localNS, bNS, "urn:test:new", aNS}
	path := []*ua.QualifiedName{{NamespaceIndex: 2, Name: "Part"}, {Name: "Time"}}
	literal := func(v any) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(v)})
	}
	req := NewMonitoredItemCreateRequestWithDefaults(ua.NewNumericNodeID(2, 70000), ua.AttributeIDEventNotifier, 5)
	req.ItemToMonitor.DataEncoding = &ua.QualifiedName{NamespaceIndex: 3, Name: "Vendor"}
	req.RequestedParameters.Filter = ua.NewExtensionObject(&ua.EventFilter{
		SelectClauses: []*ua.SimpleAttributeOperand{{TypeDefinitionID: ua.NewFourByteNodeID(2, 1001), BrowsePath: path, AttributeID: ua.AttributeIDValue}},
		WhereClause: &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{
			FilterOperator: ua.FilterOperatorOfType,
			FilterOperands: []*ua.ExtensionObject{
				literal(ua.NewNumericNodeID(2, 1002)),
				literal([]*ua.NodeID{ua.NewNumericNodeID(0, 1), ua.NewNumericNodeID(3, 1)}),
				literal(&ua.QualifiedName{NamespaceIndex: 2, Name: "q"}),
				ua.NewExtensionObject(&ua.ElementOperand{Index: 0}),
				ua.NewExtensionObject(&ua.AttributeOperand{
					NodeID:     ua.NewStringNodeID(3, "n"),
					BrowsePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{ReferenceTypeID: ua.NewNumericNodeID(2, 3), TargetName: &ua.QualifiedName{NamespaceIndex: 3, Name: "t"}}}},
				}),
			},
		}}},
	})
	mi := &monitoredItem{req: req, itemNS: from, paramsNS: from}
	got, err := mapItem(mi, to)
	require.NoError(t, err)
	require.Equal(t, to, got.itemNS)
	require.Equal(t, to, got.paramsNS)

	item, params := got.req.ItemToMonitor, got.req.RequestedParameters
	require.Equal(t, "ns=4;i=70000", item.NodeID.String())
	require.Equal(t, uint16(2), item.DataEncoding.NamespaceIndex)
	require.Equal(t, uint32(5), params.ClientHandle)
	f := params.Filter.Value.(*ua.EventFilter)
	require.Equal(t, "ns=4;i=1001", f.SelectClauses[0].TypeDefinitionID.String())
	require.Equal(t, uint16(4), f.SelectClauses[0].BrowsePath[0].NamespaceIndex)
	require.Equal(t, uint16(0), f.SelectClauses[0].BrowsePath[1].NamespaceIndex)
	ops := f.WhereClause.Elements[0].FilterOperands
	value := func(i int) any { return ops[i].Value.(*ua.LiteralOperand).Value.Value() }
	require.Equal(t, "ns=4;i=1002", value(0).(*ua.NodeID).String())
	require.Equal(t, "ns=2;i=1", value(1).([]*ua.NodeID)[1].String())
	require.Equal(t, uint16(4), value(2).(*ua.QualifiedName).NamespaceIndex)
	at := ops[4].Value.(*ua.AttributeOperand)
	require.Equal(t, "ns=2;s=n", at.NodeID.String())
	require.Equal(t, "ns=4;i=3", at.BrowsePath.Elements[0].ReferenceTypeID.String())
	require.Equal(t, uint16(2), at.BrowsePath.Elements[0].TargetName.NamespaceIndex)

	// The request of the caller is as it was.
	require.Equal(t, "ns=2;i=70000", req.ItemToMonitor.NodeID.String())
	require.Equal(t, uint16(2), path[0].NamespaceIndex)

	t.Run("the same table", func(t *testing.T) {
		got, err := mapItem(mi, append([]string(nil), from...))
		require.NoError(t, err)
		require.Same(t, req.ItemToMonitor, got.req.ItemToMonitor)
		require.Same(t, req.RequestedParameters, got.req.RequestedParameters)
	})
	t.Run("no filter", func(t *testing.T) {
		plain := NewMonitoredItemCreateRequestWithDefaults(ua.NewNumericNodeID(2, 1), ua.AttributeIDValue, 1)
		got, err := mapItem(&monitoredItem{req: plain, itemNS: from, paramsNS: from}, to)
		require.NoError(t, err)
		require.Nil(t, got.req.RequestedParameters.Filter)
		got, err = mapItem(&monitoredItem{req: &ua.MonitoredItemCreateRequest{}, itemNS: from, paramsNS: from}, to)
		require.NoError(t, err)
		require.Nil(t, got.req.RequestedParameters)
	})
	t.Run("no table", func(t *testing.T) {
		got, err := mapItem(&monitoredItem{req: req}, to)
		require.NoError(t, err)
		require.Same(t, req.ItemToMonitor, got.req.ItemToMonitor)
		require.Empty(t, got.itemNS)
		require.Empty(t, got.paramsNS)
	})
	for name, change := range map[string]func(r *ua.MonitoredItemCreateRequest){
		"NodeId":            func(r *ua.MonitoredItemCreateRequest) { r.ItemToMonitor.NodeID = ua.NewNumericNodeID(2, 1) },
		"NodeId past table": func(r *ua.MonitoredItemCreateRequest) { r.ItemToMonitor.NodeID = ua.NewNumericNodeID(4, 1) },
		"DataEncoding": func(r *ua.MonitoredItemCreateRequest) {
			r.ItemToMonitor.DataEncoding = &ua.QualifiedName{NamespaceIndex: 2, Name: "x"}
		},
		"AggregateType": func(r *ua.MonitoredItemCreateRequest) {
			r.RequestedParameters.Filter = ua.NewExtensionObject(&ua.AggregateFilter{
				AggregateType: ua.NewNumericNodeID(2, 1), AggregateConfiguration: &ua.AggregateConfiguration{},
			})
		},
		"BrowsePath": func(r *ua.MonitoredItemCreateRequest) {
			r.RequestedParameters.Filter = ua.NewExtensionObject(&ua.EventFilter{
				SelectClauses: []*ua.SimpleAttributeOperand{{TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), BrowsePath: path, AttributeID: ua.AttributeIDValue}},
				WhereClause:   &ua.ContentFilter{},
			})
		},
		// The body of a type that is not known here.
		"opaque literal": func(r *ua.MonitoredItemCreateRequest) {
			r.RequestedParameters.Filter = rawEO(ua.NewNumericNodeID(0, 424242), []byte{1, 2, 3})
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewMonitoredItemCreateRequestWithDefaults(ua.NewNumericNodeID(3, 1), ua.AttributeIDValue, 1)
			change(r)
			_, err := mapItem(&monitoredItem{req: r, itemNS: from, paramsNS: from}, []string{uaNS, localNS, bNS, bNS + ":2", bNS + ":3"})
			require.ErrorIs(t, err, errors.ErrNamespaceNotFound)
			require.ErrorIs(t, err, ua.StatusBadNodeIDUnknown)
		})
	}
}

// WatchValues of a server without Subscriptions reads the same nodes in a new
// session with another NamespaceArray; one whose namespace is gone is one the
// server does not have.
//
// Regression: it read the nodes of the namespaces that took the indexes.
func TestWatchValuesRenewsNodeIDs(t *testing.T) {
	s := newMovingServer(t, aNS, bNS)
	c := s.client(t, AutoReconnect(false))
	ctx := context.Background()
	w := &valueWatch{c: c, nodeIDs: []*ua.NodeID{ua.NewStringNodeID(2, "x"), ua.NewNumericNodeID(3, 70000)}}
	from := c.Namespaces()
	read := func(want ...any) {
		t.Helper()
		values, err := w.readValues(ctx, from)
		require.NoError(t, err)
		require.Len(t, values, len(want))
		for i, v := range want {
			if st, ok := v.(ua.StatusCode); ok {
				require.Equal(t, st, values[i].Status)
				continue
			}
			require.Equal(t, v, values[i].Value.Value())
		}
	}
	activate := func() {
		session, err := c.CreateSession(ctx, c.cfg.session)
		require.NoError(t, err)
		require.NoError(t, c.ActivateSession(ctx, session))
	}
	read(aNS, bNS)

	s.set("urn:test:new", bNS, aNS)
	activate()
	read(aNS, bNS)
	s.set(bNS)
	activate()
	read(ua.StatusBadNodeIDUnknown, bNS)
	s.set()
	activate()
	read(ua.StatusBadNodeIDUnknown, ua.StatusBadNodeIDUnknown)

	s.set(bNS, aNS)
	activate()
	s.mu.Lock()
	s.fail = 1
	s.mu.Unlock()
	_, err := w.readValues(ctx, from)
	require.ErrorIs(t, err, ua.StatusBadInternalError)

	// The session is replaced between the NamespaceArray and the values: these
	// are read again.
	read(aNS, bNS)
	activate()
	second := c.Session()
	c.setSession(&Session{resp: second.resp})
	s.mu.Lock()
	n := len(s.values)
	s.onArray = func() { c.setSession(second) }
	s.mu.Unlock()
	read(aNS, bNS)
	require.Len(t, s.values, n+2)

	s.mu.Lock()
	s.fault = true
	s.mu.Unlock()
	_, err = w.readValues(ctx, from)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	w.nodeIDs = nil
	_, err = w.readValues(ctx, nil)
	require.ErrorIs(t, err, ua.StatusBadNothingToDo)
	values, err := w.readMapped(ctx, from, nil)
	require.NoError(t, err)
	require.Empty(t, values)
}
