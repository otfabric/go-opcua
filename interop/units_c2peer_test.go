//go:build interop

// SPDX-License-Identifier: MIT

// ConformanceUnits of the go-opcua client (docs/profiles.md) against the peer
// servers: go-opcua client → peer server.
// COVERAGE.md: discovery.get-endpoints, discovery.find-servers-uri,
// discovery.watch-servers, session.client.keep-alive, read.structure,
// subscription.client.structure, subscription.client.index-range,
// subscription.client.multiple, subscription.client.get-monitored-items,
// subscription.client.resend-data, nodemgmt.nodeid-types,
// security.client.default-certificate
//
// The tests of async-opcua, UA-.NETStandard, node-opcua and opcua-asyncio are
// in their *_peer_test.go files.

package interop

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// assertGetEndpoints: GetEndpoints returns the endpoints of a secured peer
// server, with its certificate, the security policies and modes of the fixture
// and the user token policies (Part 4 §5.5.4). pki is the identity of the
// server in the test PKI.
func assertGetEndpoints(t *testing.T, endpoint, pki string) {
	t.Helper()
	ctx := shortTestCtx(t)
	eps, err := opcua.GetEndpoints(ctx, endpoint)
	if err != nil {
		t.Fatalf("GetEndpoints: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(pkiDir(t), pki, "cert.crt"))
	if err != nil {
		t.Fatalf("certificate of the peer: %v", err)
	}
	if b, _ := pem.Decode(raw); b != nil {
		raw = b.Bytes
	}
	for _, want := range []struct {
		policy string
		mode   ua.MessageSecurityMode
	}{
		{"Basic256Sha256", ua.MessageSecurityModeSign},
		{"Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt},
		{"Aes128_Sha256_RsaOaep", ua.MessageSecurityModeSignAndEncrypt},
		{"Aes256_Sha256_RsaPss", ua.MessageSecurityModeSignAndEncrypt},
	} {
		i := slices.IndexFunc(eps, func(ep *ua.EndpointDescription) bool {
			return ep.SecurityPolicyURI == ua.FormatSecurityPolicyURI(want.policy) && ep.SecurityMode == want.mode
		})
		if i < 0 {
			t.Errorf("no endpoint with %s %v among %d", want.policy, want.mode, len(eps))
			continue
		}
		ep := eps[i]
		if !bytes.HasPrefix(ep.ServerCertificate, raw) {
			t.Errorf("%s %v: another server certificate than that of %s", want.policy, want.mode, pki)
		}
		if cert, err := x509.ParseCertificate(raw); err != nil || ep.Server == nil ||
			len(cert.URIs) == 0 || ep.Server.ApplicationURI != cert.URIs[0].String() {
			t.Errorf("%s %v: server %+v, certificate %v", want.policy, want.mode, ep.Server, err)
		}
		if ep.TransportProfileURI != "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary" {
			t.Errorf("%s %v: transport profile %q", want.policy, want.mode, ep.TransportProfileURI)
		}
		if !slices.ContainsFunc(ep.UserIdentityTokens, func(p *ua.UserTokenPolicy) bool { return p.TokenType == ua.UserTokenTypeAnonymous }) {
			t.Errorf("%s %v: no Anonymous user token policy", want.policy, want.mode)
		}
	}
}

// assertFindServersURI: FindServers with serverUris returns the server of that
// URI, and none for another URI (Part 4 §5.5.2.2).
func assertFindServersURI(t *testing.T, endpoint string) {
	t.Helper()
	c := dialClient(t, endpoint)
	ctx := shortTestCtx(t)
	all, err := c.FindServersWithFilter(ctx, nil, nil)
	if err != nil {
		t.Fatalf("FindServers: %v", err)
	}
	if len(all.Servers) == 0 || all.Servers[0].ApplicationURI == "" {
		t.Fatalf("FindServers: %+v", all.Servers)
	}
	uri := all.Servers[0].ApplicationURI
	one, err := c.FindServersWithFilter(ctx, nil, []string{uri})
	if err != nil {
		t.Fatalf("FindServers %s: %v", uri, err)
	}
	if len(one.Servers) != 1 || one.Servers[0].ApplicationURI != uri || len(one.Servers[0].DiscoveryURLs) == 0 {
		t.Errorf("FindServers %s: %+v, want that server and its DiscoveryUrls", uri, one.Servers)
	}
	none, err := c.FindServersWithFilter(ctx, nil, []string{"urn:otfabric:interop:no-such-server"})
	if err != nil {
		t.Fatalf("FindServers of an unknown URI: %v", err)
	}
	if len(none.Servers) != 0 {
		t.Errorf("FindServers of an unknown URI: %+v", none.Servers)
	}
}

// requests returns how many requests of type typ were sent since reset, and
// how many of them got no response yet.
func (r *chunkRecorder) requests(typ string) (sent, outstanding int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for reqID := range r.sent[typ] {
		if r.recv[reqID] == 0 {
			outstanding++
		}
	}
	return len(r.sent[typ]), outstanding
}

// dialRecorded is dialClient with a chunkRecorder and more options.
func dialRecorded(t *testing.T, endpoint string, opts ...opcua.Option) (*opcua.Client, *chunkRecorder) {
	t.Helper()
	rec := newChunkRecorder()
	c, err := opcua.NewClient(endpoint, append([]opcua.Option{opcua.InsecureNoSecurity(), opcua.SecurityModeString("None"),
		opcua.AuthAnonymous(), opcua.WithLogger(slog.New(callback.SyncHandler{Handler: rec}))}, opts...)...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect(%q): %v", endpoint, err)
	}
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c, rec
}

// assertSessionKeepAlive: an idle client keeps its session beyond the revised
// session timeout with Read requests of its own (ConformanceUnit Session
// Client KeepAlive; Part 4 §5.7.2: the session of a client that fails to issue
// a service request within the timeout is closed).
func assertSessionKeepAlive(t *testing.T, endpoint string) {
	t.Helper()
	c, rec := dialRecorded(t, endpoint, opcua.SessionTimeout(10*time.Second))
	session := c.Session()
	revised := session.RevisedTimeout()
	if revised <= 0 || revised > 20*time.Second {
		t.Fatalf("revised session timeout %v for 10 s", revised)
	}
	rec.reset()
	time.Sleep(revised + revised/2)
	if sent, _ := rec.requests("*ua.ReadRequest"); sent < 2 {
		t.Errorf("%d Read requests in %v, want the keep-alives after half the timeout each", sent, revised+revised/2)
	}
	ctx := shortTestCtx(t)
	dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, id.ServerServerStatusState))
	if err != nil || dv.Status != ua.StatusOK {
		t.Fatalf("Read after %v idle: %v %+v", revised+revised/2, err, dv)
	}
	if got := c.Session(); got != session {
		t.Errorf("another session %v, want %v kept", got.SessionID(), session.SessionID())
	}
	if n, _ := rec.requests("*ua.CreateSessionRequest"); n != 0 {
		t.Errorf("%d sessions were created after the first", n)
	}
}

// peerAnswer is told of an answer that the specification does not have before the
// test fails for it: it skips for exactly the answer that the ledger has for the
// peer. nil has none.
type peerAnswer func(t *testing.T, answer any)

func (known peerAnswer) check(t *testing.T, answer any) {
	t.Helper()
	if known != nil {
		known(t, answer)
	}
}

// checkServerStatus checks a ServerStatusDataType of a running server, whose
// CurrentTime may be the slack before its StartTime.
func checkServerStatus(t *testing.T, v *ua.Variant, slack time.Duration) {
	t.Helper()
	if v == nil {
		t.Fatal("no ServerStatus")
	}
	eo, ok := v.Value().(*ua.ExtensionObject)
	if !ok {
		t.Fatalf("ServerStatus is a %T", v.Value())
	}
	st, ok := eo.Value.(*ua.ServerStatusDataType)
	if !ok {
		t.Fatalf("ServerStatus is a %T (%v)", eo.Value, eo.TypeID)
	}
	if st.State != ua.ServerStateRunning || st.StartTime.IsZero() || st.CurrentTime.Before(st.StartTime.Add(-slack)) || st.BuildInfo == nil {
		t.Errorf("ServerStatus %+v", st)
	}
}

// assertReadStructure reads and decodes the ServerStatus, a Structure with a
// nested BuildInfo (ConformanceUnit Attribute Client Read Complex).
func assertReadStructure(t *testing.T, endpoint string) {
	t.Helper()
	readStructure(t, endpoint, 0)
}

func readStructure(t *testing.T, endpoint string, slack time.Duration) {
	t.Helper()
	c := dialClient(t, endpoint)
	dv, err := c.ReadValue(shortTestCtx(t), ua.NewNumericNodeID(0, id.ServerServerStatus))
	if err != nil || dv.Status != ua.StatusOK {
		t.Fatalf("Read ServerStatus: %v %+v", err, dv)
	}
	checkServerStatus(t, dv.Value, slack)
}

// monitorNode monitors the Value of node in a new subscription.
func monitorNode(t *testing.T, c *opcua.Client, node *ua.NodeID, indexRange string, interval time.Duration) (*opcua.Subscription, chan *opcua.PublishNotificationData) {
	t.Helper()
	ctx := shortTestCtx(t)
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: interval}, ch)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	req := opcua.NewMonitoredItemCreateRequestWithDefaults(node, ua.AttributeIDValue, 1)
	req.ItemToMonitor.IndexRange = indexRange
	req.RequestedParameters.SamplingInterval = 100
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, req)
	if err != nil {
		t.Fatalf("Monitor %v [%s]: %v", node, indexRange, err)
	}
	if res.Results[0].StatusCode != ua.StatusOK {
		t.Fatalf("Monitor %v [%s]: %v", node, indexRange, res.Results[0].StatusCode)
	}
	return sub, ch
}

// assertMonitorStructure monitors and decodes the ServerStatus (ConformanceUnit
// Monitor Client Complex Value).
func assertMonitorStructure(t *testing.T, endpoint string) {
	t.Helper()
	monitorStructure(t, endpoint, 0)
}

func monitorStructure(t *testing.T, endpoint string, slack time.Duration) {
	t.Helper()
	c := dialClient(t, endpoint)
	_, ch := monitorNode(t, c, ua.NewNumericNodeID(0, id.ServerServerStatus), "", 200*time.Millisecond)
	dcn := collectDataChange(t, ch, 1, 20*time.Second)
	checkServerStatus(t, dcn.MonitoredItems[0].Value.Value, slack)
}

// assertMonitorIndexRange: a MonitoredItem with an IndexRange reports the
// elements it selects, after a Write of the array too (ConformanceUnit Monitor
// Client by Index; Part 4 §7.27).
func assertMonitorIndexRange(t *testing.T, endpoint string) {
	t.Helper()
	monitorIndexRange(t, endpoint, nil)
}

func monitorIndexRange(t *testing.T, endpoint string, known peerAnswer) {
	t.Helper()
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	node := ua.NewStringNodeID(nsIdx, "Array.Int32")
	_, ch := monitorNode(t, c, node, "1:2", 200*time.Millisecond)
	next := func(want ...int32) {
		t.Helper()
		dcn := collectDataChange(t, ch, 1, 20*time.Second)
		v := dcn.MonitoredItems[len(dcn.MonitoredItems)-1].Value
		if v.Value == nil {
			t.Fatalf("notification without a value: %v", v.Status)
		}
		if got, ok := v.Value.Value().([]int32); !ok || !slices.Equal(got, want) {
			known.check(t, v.Value.Value())
			t.Fatalf("notification of [1:2]: %v, want %v", v.Value.Value(), want)
		}
	}
	next(1, -1)
	resp, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
		NodeID: node, AttributeID: ua.AttributeIDValue,
		Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]int32{0, 71, 72, 3, 4, 5})},
	}}})
	if err != nil || len(resp.Results) != 1 || resp.Results[0] != ua.StatusOK {
		t.Fatalf("Write of the array: %v %+v", err, resp)
	}
	next(71, 72)
}

// assertMultipleSubscriptions: three subscriptions of one session deliver
// their own notifications, and the client keeps several Publish requests
// outstanding at the server (ConformanceUnits Subscription Client Multiple and
// Subscription Client Publish Multiple).
func assertMultipleSubscriptions(t *testing.T, endpoint string) {
	t.Helper()
	c, rec := dialRecorded(t, endpoint)
	_, nsIdx := findNS(t, c)
	nodes := []*ua.NodeID{
		ua.NewStringNodeID(nsIdx, "Scalar.Int32"),
		ua.NewStringNodeID(nsIdx, "Dynamic.Counter"),
		ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime),
	}
	ids := map[uint32]bool{}
	var subs []*opcua.Subscription
	var chans []chan *opcua.PublishNotificationData
	for _, n := range nodes {
		sub, ch := monitorNode(t, c, n, "", 250*time.Millisecond)
		ids[sub.SubscriptionID] = true
		subs, chans = append(subs, sub), append(chans, ch)
	}
	if len(ids) != len(nodes) {
		t.Fatalf("SubscriptionIds %v, want %d of them", ids, len(nodes))
	}
	for i, ch := range chans {
		deadline := time.After(20 * time.Second)
		for done := false; !done; {
			select {
			case msg := <-ch:
				if msg.Error != nil {
					t.Fatalf("subscription %d: %v", i, msg.Error)
				}
				if msg.SubscriptionID != subs[i].SubscriptionID {
					t.Fatalf("subscription %d: a notification of %d", subs[i].SubscriptionID, msg.SubscriptionID)
				}
				_, done = msg.Value.(*ua.DataChangeNotification)
			case <-deadline:
				t.Fatalf("subscription %d: no notification", i)
			}
		}
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, n := rec.requests("*ua.PublishRequest"); n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			sent, n := rec.requests("*ua.PublishRequest")
			t.Fatalf("%d Publish requests, %d outstanding, want 2 or more", sent, n)
		}
	}
}

// assertGetMonitoredItems: GetMonitoredItems returns the server and client
// handles of the items of a subscription (Part 5 §9.1).
func assertGetMonitoredItems(t *testing.T, endpoint string) {
	t.Helper()
	getMonitoredItems(t, endpoint, nil)
}

func getMonitoredItems(t *testing.T, endpoint string, known peerAnswer) {
	t.Helper()
	c := dialClient(t, endpoint)
	_, nsIdx := findNS(t, c)
	ctx := shortTestCtx(t)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 250 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 64))
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth,
		opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(nsIdx, "Scalar.Int32"), ua.AttributeIDValue, 4711),
		opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(nsIdx, "Scalar.String"), ua.AttributeIDValue, 4712))
	if err != nil {
		t.Fatalf("Monitor: %v", err)
	}
	want := map[uint32]uint32{} // server handle -> client handle
	for i, r := range res.Results {
		if r.StatusCode != ua.StatusOK {
			t.Fatalf("item %d: %v", i, r.StatusCode)
		}
		want[r.MonitoredItemID] = uint32(4711 + i)
	}
	out, err := sub.GetMonitoredItems(ctx)
	if err != nil {
		known.check(t, err)
		t.Fatalf("GetMonitoredItems: %v", err)
	}
	if len(out.ServerHandles) != 2 || len(out.ClientHandles) != 2 {
		t.Fatalf("GetMonitoredItems: %+v", out)
	}
	for i, h := range out.ServerHandles {
		if want[h] != out.ClientHandles[i] {
			t.Errorf("GetMonitoredItems: item %d has the client handle %d, want %d", h, out.ClientHandles[i], want[h])
		}
	}
}

// assertResendData: after ResendData the server sends the value of a
// MonitoredItem again although it did not change (Part 5 §9.2).
func assertResendData(t *testing.T, endpoint string) {
	t.Helper()
	resendData(t, endpoint, nil)
}

func resendData(t *testing.T, endpoint string, known peerAnswer) {
	t.Helper()
	c := dialClient(t, endpoint)
	_, nsIdx := findNS(t, c)
	sub, ch := monitorNode(t, c, ua.NewStringNodeID(nsIdx, "Scalar.Int32"), "", 200*time.Millisecond)
	value := func() any {
		t.Helper()
		return collectDataChange(t, ch, 1, 20*time.Second).MonitoredItems[0].Value.Value.Value()
	}
	if v := value(); v != int32(-123456789) {
		t.Fatalf("initial value %v", v)
	}
	// Nothing more comes of a value that does not change.
	select {
	case msg := <-ch:
		if _, ok := msg.Value.(*ua.DataChangeNotification); ok || msg.Error != nil {
			t.Fatalf("a notification without a change: %+v %v", msg.Value, msg.Error)
		}
	case <-time.After(time.Second):
	}
	if err := sub.ResendData(shortTestCtx(t)); err != nil {
		known.check(t, err)
		t.Fatalf("ResendData: %v", err)
	}
	if v := value(); v != int32(-123456789) {
		t.Errorf("value after ResendData %v", v)
	}
}

// assertNodeIDTypes adds, reads, browses and deletes a Node with a NodeId of
// each IdType (ConformanceUnit Address Space Client NodeId IdTypes; Part 3
// §8.2.3).
func assertNodeIDTypes(t *testing.T, endpoint string) {
	t.Helper()
	c := dialClient(t, endpoint)
	_, nsIdx := findNS(t, c)
	parent := ua.NewStringNodeID(nsIdx, "Compatibility")
	for i, node := range []*ua.NodeID{
		ua.NewNumericNodeID(nsIdx, 4242042),
		ua.NewStringNodeID(nsIdx, "Units.Added"),
		ua.NewGUIDNodeID(nsIdx, "6B29FC40-CA47-1067-B31D-00DD010662DA"),
		ua.NewByteStringNodeID(nsIdx, []byte{0, 1, 0xFE, 0xFF, 'o', 'p', 'a', 'q', 'u', 'e'}),
	} {
		ctx := shortTestCtx(t)
		add, err := c.AddNodes(ctx, addVariableRequest(nsIdx, parent, node, int32(100+i)))
		if err != nil || len(add.Results) != 1 || add.Results[0].StatusCode != ua.StatusOK {
			t.Fatalf("AddNodes %v: %v %+v", node, err, add)
		}
		if got := add.Results[0].AddedNodeID; !node.Equal(got) {
			t.Errorf("AddNodes %v: added %v", node, got)
		}
		dv, err := c.ReadValue(ctx, node)
		if err != nil || dv.Status != ua.StatusOK || dv.Value.Value() != int32(100+i) {
			t.Errorf("Read %v: %v %+v", node, err, dv)
		}
		refs, err := c.BrowseAll(ctx, parent)
		if err != nil || !slices.ContainsFunc(refs, func(r *ua.ReferenceDescription) bool { return r.NodeID != nil && node.Equal(r.NodeID.NodeID) }) {
			t.Errorf("Browse: no reference to %v (%v)", node, err)
		}
		del, err := c.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: []*ua.DeleteNodesItem{{NodeID: node, DeleteTargetReferences: true}}})
		if err != nil || len(del.Results) != 1 || del.Results[0] != ua.StatusOK {
			t.Errorf("DeleteNodes %v: %v %+v", node, err, del)
		}
	}
}

// TestOpen62541Server_Units: ConformanceUnits of the go-opcua client with the
// open62541 server.
func TestOpen62541Server_Units(t *testing.T) {
	h := startOpen62541Server(t)
	t.Run("coverage/discovery.find-servers-uri/go-client-to-open62541-server", func(t *testing.T) { assertFindServersURI(t, h.endpoint) })
	t.Run("coverage/session.client.keep-alive/go-client-to-open62541-server", func(t *testing.T) { assertSessionKeepAlive(t, h.endpoint) })
	t.Run("coverage/read.structure/go-client-to-open62541-server", func(t *testing.T) { assertReadStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.structure/go-client-to-open62541-server", func(t *testing.T) { assertMonitorStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.index-range/go-client-to-open62541-server", func(t *testing.T) { assertMonitorIndexRange(t, h.endpoint) })
	t.Run("coverage/subscription.client.multiple/go-client-to-open62541-server", func(t *testing.T) { assertMultipleSubscriptions(t, h.endpoint) })
	t.Run("coverage/subscription.client.get-monitored-items/go-client-to-open62541-server", func(t *testing.T) { assertGetMonitoredItems(t, h.endpoint) })
	t.Run("coverage/subscription.client.resend-data/go-client-to-open62541-server", func(t *testing.T) { assertResendData(t, h.endpoint) })
	t.Run("coverage/nodemgmt.nodeid-types/go-client-to-open62541-server", func(t *testing.T) { assertNodeIDTypes(t, h.endpoint) })
}

// TestOpen62541Server_GetEndpoints: GetEndpoints of the secured open62541
// server.
func TestOpen62541Server_GetEndpoints(t *testing.T) {
	t.Run("coverage/discovery.get-endpoints/go-client-to-open62541-server", func(t *testing.T) {
		assertGetEndpoints(t, startOpen62541SecureServer(t).endpoint, "open62541-server")
	})
}

// TestOpen62541Server_ClientDefaultCertificate: the default certificate of the
// go-opcua client with the secured open62541 server.
func TestOpen62541Server_ClientDefaultCertificate(t *testing.T) {
	t.Run("coverage/security.client.default-certificate/go-client-to-open62541-server", func(t *testing.T) {
		assertClientDefaultCertificate(t, open62541Env, defaultOpen62541Image, "open62541-server")
	})
}

// TestMiloServer_Units: ConformanceUnits of the go-opcua client with the
// Eclipse Milo server.
func TestMiloServer_Units(t *testing.T) {
	h := startMiloServer(t)
	t.Run("coverage/discovery.find-servers-uri/go-client-to-milo-server", func(t *testing.T) { assertFindServersURI(t, h.endpoint) })
	t.Run("coverage/session.client.keep-alive/go-client-to-milo-server", func(t *testing.T) { assertSessionKeepAlive(t, h.endpoint) })
	t.Run("coverage/read.structure/go-client-to-milo-server", func(t *testing.T) { assertReadStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.structure/go-client-to-milo-server", func(t *testing.T) { assertMonitorStructure(t, h.endpoint) })
	t.Run("coverage/subscription.client.index-range/go-client-to-milo-server", func(t *testing.T) { assertMonitorIndexRange(t, h.endpoint) })
	t.Run("coverage/subscription.client.multiple/go-client-to-milo-server", func(t *testing.T) { assertMultipleSubscriptions(t, h.endpoint) })
	t.Run("coverage/subscription.client.get-monitored-items/go-client-to-milo-server", func(t *testing.T) { assertGetMonitoredItems(t, h.endpoint) })
	t.Run("coverage/subscription.client.resend-data/go-client-to-milo-server", func(t *testing.T) { assertResendData(t, h.endpoint) })
}

// TestMiloServer_GetEndpoints: GetEndpoints of the secured Eclipse Milo server.
func TestMiloServer_GetEndpoints(t *testing.T) {
	t.Run("coverage/discovery.get-endpoints/go-client-to-milo-server", func(t *testing.T) {
		assertGetEndpoints(t, startMiloSecureServer(t).endpoint, "milo-server")
	})
}

// TestMiloServer_ClientDefaultCertificate: the default certificate of the
// go-opcua client with the secured Eclipse Milo server.
func TestMiloServer_ClientDefaultCertificate(t *testing.T) {
	t.Run("coverage/security.client.default-certificate/go-client-to-milo-server", func(t *testing.T) {
		assertClientDefaultCertificate(t, miloEnv, defaultMiloImage, "milo-server")
	})
}

// assertWatchServers: WatchServers at the DiscoveryEndpoint endpoint reports the
// go-opcua server uri that registers there after the first FindServers response
// (Part 4 §5.5.2, ConformanceUnit Discovery Client Find Servers Dynamic). opts
// are the addresses, identity and registration of that server.
func assertWatchServers(t *testing.T, endpoint, uri string, opts ...server.Option) {
	t.Helper()
	srv, err := server.New(append(opts,
		server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.ApplicationURI(uri),
		server.ServerName("go-opcua registrant"),
	)...)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })
	uris := func(servers []*ua.ApplicationDescription) []string {
		var out []string
		for _, s := range servers {
			out = append(out, s.ApplicationURI)
		}
		return out
	}

	ctx, cancel := context.WithTimeout(context.Background(), discoveryWait)
	defer cancel()
	first := true
	for change, err := range opcua.WatchServers(ctx, endpoint, 500*time.Millisecond) {
		if err != nil {
			if ctx.Err() != nil {
				t.Fatalf("%v passed without the server in a change", discoveryWait)
			}
			t.Logf("FindServers: %v", err)
			continue
		}
		if first {
			first = false
			if slices.Contains(uris(change.Servers), uri) {
				t.Fatalf("the server is known before it registers: %v", uris(change.Servers))
			}
			if len(change.Servers) == 0 {
				t.Fatal("the server does not list itself")
			}
			if err := srv.Start(context.Background()); err != nil {
				t.Fatalf("server.Start: %v", err)
			}
			continue
		}
		if !slices.Equal(uris(change.New), []string{uri}) || !slices.Contains(uris(change.Servers), uri) {
			t.Fatalf("new servers %v of %v, want %s", uris(change.New), uris(change.Servers), uri)
		}
		return
	}
	t.Fatal("the watch ended")
}

// TestOpen62541LDS_GoClientWatchesServers: WatchServers at the open62541 LDS
// reports a go-opcua server that registers after the first FindServers
// response (ConformanceUnit Discovery Client Find Servers Dynamic). The
// identities are those of TestOpen62541LDS_GoServerRegisters.
func TestOpen62541LDS_GoClientWatchesServers(t *testing.T) {
	t.Run("coverage/discovery.watch-servers/go-client-to-open62541-server", func(t *testing.T) {
		requireServerFeature(t, open62541Env, defaultOpen62541Image, "lds")
		fixtureDir, err := filepath.Abs(getEnvOr("OPCUA_INTEROP_FIXTURE_DIR", defaultFixtureDir))
		if err != nil {
			t.Fatal(err)
		}
		lds := startSecureAdapterServerIn(t, open62541Env, defaultOpen62541Image, "open62541-server", fixtureDir, "--lds")

		// The URI is that of the go-server certificate.
		assertWatchServers(t, lds.endpoint, "urn:otfabric:opcua-interop:server:go-opcua",
			server.ListenOn("0.0.0.0:0"),
			server.EndPoint("host.docker.internal", 0),
			server.Certificate(loadGoServerCert(t)),
			server.PrivateKey(loadGoServerKey(t)),
			server.WithDiscoveryRegistration(lds.endpoint),
		)
	})
}

// assertClientDefaultCertificate: the certificate opcua.WithDefaultCertificate
// creates is an ApplicationInstanceCertificate a peer server accepts from its
// trust list, over Basic256Sha256 SignAndEncrypt (Part 6 §6.2.2, ConformanceUnit
// Security Default ApplicationInstance Certificate). The test PKI has the
// server as serverPKI.
func assertClientDefaultCertificate(t *testing.T, imageEnv, defaultImage, serverPKI string) {
	requireOptionalPeer(t, imageEnv, defaultImage)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "own", "cert.pem"), filepath.Join(dir, "private", "key.pem")
	ca := loadCACert(t, filepath.Join(pkiDir(t), "ca", "ca.crt"))
	newClient := func(t *testing.T, endpoint string, opts ...opcua.Option) *opcua.Client {
		t.Helper()
		c, err := opcua.NewClient(endpoint, append(opts,
			opcua.ApplicationURI("urn:otfabric:go-opcua:interop:default-client-certificate"),
			opcua.WithDefaultCertificate(certFile, keyFile))...)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		return c
	}
	// The first client creates the certificate.
	newClient(t, "opc.tcp://localhost:4840", opcua.InsecureNoSecurity())

	// In a subtest each: a container has the name of its test.
	connect := func(t *testing.T, trusted string) (*opcua.Client, error) {
		t.Helper()
		h := startSecureAdapterServerTrusting(t, imageEnv, defaultImage, serverPKI, absFixtureDir(t), trusted)
		eps, err := opcua.GetEndpoints(shortTestCtx(t), h.endpoint)
		if err != nil {
			t.Fatalf("GetEndpoints: %v", err)
		}
		i := slices.IndexFunc(eps, func(e *ua.EndpointDescription) bool {
			return e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 && e.SecurityMode == ua.MessageSecurityModeSignAndEncrypt
		})
		if i < 0 {
			t.Fatalf("no endpoint with Basic256Sha256 SignAndEncrypt: %+v", eps)
		}
		eps[i].EndpointURL = h.endpoint // the mapped port
		c := newClient(t, h.endpoint, opcua.SecurityFromEndpoint(eps[i], ua.UserTokenTypeAnonymous), opcua.TrustedCertificates(ca))
		cleanup.Register(t, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = c.Close(ctx)
		})
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		defer cancel()
		return c, c.Connect(ctx)
	}
	t.Run("trusted", func(t *testing.T) {
		c, err := connect(t, certFile)
		if err != nil {
			t.Fatalf("Connect with the default certificate trusted: %v", err)
		}
		ctx, ns := findNS(t, c)
		dv, err := c.ReadValue(ctx, ua.NewStringNodeID(ns, "Scalar.Int32"))
		if err != nil || dv.Status != ua.StatusOK || dv.Value == nil {
			t.Fatalf("read with the default certificate: %v %+v", err, dv)
		}
	})
	// The test of the test: the CA of the test PKI did not issue it.
	t.Run("not trusted", func(t *testing.T) {
		if _, err := connect(t, ""); !isCertRejectionError(err) {
			t.Errorf("Connect with the default certificate not trusted: %v, want a refusal of the certificate", err)
		}
	})
}

// TestGoServer_GoClient_Units runs the assertions of the go-opcua client
// against the go-opcua server, in process: no Docker.
func TestGoServer_GoClient_Units(t *testing.T) {
	for name, f := range map[string]func(*testing.T, string){
		"find-servers-uri":    assertFindServersURI,
		"keep-alive":          assertSessionKeepAlive,
		"read-structure":      assertReadStructure,
		"monitor-structure":   assertMonitorStructure,
		"monitor-index-range": assertMonitorIndexRange,
		"multiple":            assertMultipleSubscriptions,
		"get-monitored-items": assertGetMonitoredItems,
		"resend-data":         assertResendData,
	} {
		t.Run(name, func(t *testing.T) {
			endpoint, _ := startGoServerWithOptions(t, server.ApplicationURI("urn:otfabric:go-opcua:interop:units"))
			f(t, endpoint)
		})
	}
}
