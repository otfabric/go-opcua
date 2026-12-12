// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxacid"
)

// endpointSession is a refSession with one endpoint; status are the statuses of
// the Variables read, by name, gone that the endpoint does not exist.
type endpointSession struct {
	refSession
	gone   bool
	status map[string]ua.StatusCode
}

func (s *endpointSession) Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	if s.gone {
		return &ua.BrowseResponse{Results: []*ua.BrowseResult{{StatusCode: ua.StatusBadNodeIDUnknown}}}, nil
	}
	return s.refSession.Browse(ctx, req)
}

func (s *endpointSession) Read(ctx context.Context, req *ua.ReadRequest) (*ua.ReadResponse, error) {
	res, err := s.refSession.Read(ctx, req)
	for i, r := range req.NodesToRead {
		if sc, ok := s.status[r.NodeID.StringID()]; ok {
			res.Results[i] = &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: sc}
		}
	}
	return res, err
}

const (
	incAC = 1
	incDI = 2
)

var incNSA = []string{"http://opcfoundation.org/UA/", fxacid.NamespaceURI, "http://opcfoundation.org/UA/DI/", "urn:x", "urn:y"}

// newEndpoint returns the target of a server with the endpoint ep.
func newEndpoint(created any, related *uafx.RelatedEndpoint) (*endpointSession, *target, *ua.NodeID) {
	s := &endpointSession{status: map[string]ua.StatusCode{}}
	n := ua.NewStringNodeID(3, "ep")
	ref := func(name string, ns uint16) *ua.ReferenceDescription {
		return &ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(3, name), "", 0), IsForward: true,
			BrowseName: &ua.QualifiedName{NamespaceIndex: ns, Name: name}}
	}
	s.refs = map[string][]*ua.ReferenceDescription{
		n.String(): {ref("ConnectionManagerApplicationUri", incAC), ref("RelatedEndpoint", incAC), ref("Diagnostics", incDI), ref("Status", incAC)},
		ua.NewStringNodeID(3, "Diagnostics").String(): {ref("CreationTime", incAC)},
	}
	s.values = map[string]any{"ConnectionManagerApplicationUri": cmURI, "RelatedEndpoint": ua.NewExtensionObject(related), "Status": int32(2)}
	if created != nil {
		s.values["CreationTime"] = created
	}
	tg := testTarget(s)
	tg.nsa, tg.idx = incNSA, map[string]uint16{fxacid.NamespaceURI: incAC}
	tg.server = serverEvidence{ApplicationURI: "urn:srv", Source: identityReported}
	return s, tg, n
}

// TestIncarnation: what proves, before a change, that an endpoint is the one
// recorded.
func TestIncarnation(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ours, theirs := &uafx.RelatedEndpoint{Address: "opc.tcp://a"}, &uafx.RelatedEndpoint{Address: "opc.tcp://b"}
	body, err := ua.Encode(ours)
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		unmarked bool // no CreationTime
		pre      bool
		related  *uafx.RelatedEndpoint
		change   func(s *endpointSession, tg *target, r *record)
		want     Ownership
	}{
		{name: "the endpoint", want: 0},
		{name: "unmarked", unmarked: true, want: 0},
		{name: "preconfigured", pre: true, want: 0},
		{name: "preconfigured, related to another", pre: true, related: theirs, want: Unresolved},
		{name: "preconfigured and unmarked, related to another", pre: true, unmarked: true, related: theirs, want: Unresolved},
		{name: "related to another", related: theirs, want: 0},
		{name: "preconfigured, its RelatedEndpoint is not read", pre: true, change: func(s *endpointSession, _ *target, _ *record) {
			s.status["RelatedEndpoint"] = ua.StatusBadUserAccessDenied
		}, want: TakenPreconfigured},
		{name: "preconfigured, its RelatedEndpoint does not decode", pre: true, change: func(s *endpointSession, _ *target, _ *record) {
			s.values["RelatedEndpoint"] = ua.NewExtensionObject(&ua.Argument{})
		}, want: TakenPreconfigured},
		{name: "unmarked, not read", unmarked: true, change: func(s *endpointSession, _ *target, _ *record) {
			s.status["ConnectionManagerApplicationUri"] = ua.StatusBadTimeout
		}, want: KnownOwned},
		{name: "unmarked, another ConnectionManager", unmarked: true, change: func(s *endpointSession, _ *target, _ *record) {
			s.values["ConnectionManagerApplicationUri"] = "urn:other"
		}, want: Unresolved},
		{name: "unmarked, gone", unmarked: true, change: func(s *endpointSession, _ *target, _ *record) { s.gone = true }, want: 0},
		{name: "gone", change: func(s *endpointSession, _ *target, _ *record) { s.gone = true }, want: 0},
		{name: "unmarked, no AC namespace", unmarked: true, change: func(_ *endpointSession, tg *target, _ *record) { tg.idx = nil }, want: KnownOwned},
		{name: "another NamespaceArray", change: func(_ *endpointSession, _ *target, r *record) { r.nsa = []string{"x"} }, want: Unverified},
		{name: "another server", change: func(_ *endpointSession, tg *target, _ *record) { tg.server.ApplicationURI = "urn:b" }, want: Unresolved},
		{name: "unmarked, another server", unmarked: true, change: func(_ *endpointSession, tg *target, _ *record) { tg.server.ApplicationURI = "urn:b" }, want: Unresolved},
		{name: "no identity", change: func(_ *endpointSession, tg *target, _ *record) { tg.server = serverEvidence{} }, want: Unverified},
		{name: "unmarked, no identity", unmarked: true, change: func(_ *endpointSession, tg *target, _ *record) { tg.server = serverEvidence{} }, want: KnownOwned},
		{name: "not authenticated now", change: func(_ *endpointSession, _ *target, r *record) { r.server.Source = identityAuthenticated }, want: Unverified},
		{name: "another certificate", change: func(_ *endpointSession, tg *target, r *record) {
			r.server.Source, tg.server.Source = identityAuthenticated, identityAuthenticated
			r.server.Thumbprint, tg.server.Thumbprint = []byte{1}, []byte{2}
		}, want: 0},
		{name: "no identity recorded", change: func(_ *endpointSession, _ *target, r *record) { r.server = serverEvidence{} }, want: 0},
		{name: "no NodeId", change: func(_ *endpointSession, _ *target, r *record) { r.NodeID = nil }, want: 0},
	} {
		var created any
		rec := &record{nsa: incNSA, server: serverEvidence{ApplicationURI: "urn:srv", Source: identityReported}, param: storedParam{Set: true, Related: body}}
		rec.Class = KnownOwned
		if tc.pre {
			rec.Class = TakenPreconfigured
		}
		if !tc.unmarked {
			created, rec.created = at, at
		}
		if tc.related == nil {
			tc.related = ours
		}
		s, tg, n := newEndpoint(created, tc.related)
		rec.NodeID = n
		if tc.change != nil {
			tc.change(s, tg, rec)
		}
		x := &run{m: &Manager{opts: Options{ApplicationURI: cmURI}}, s: &set{}}
		got, why := x.incarnation(context.Background(), tg, rec)
		require.Equal(t, tc.want, got, "%s: %s", tc.name, why)
		require.Equal(t, tc.want == 0, why == "", tc.name)
	}
	got, _ := (&run{}).incarnation(context.Background(), nil, &record{})
	require.Zero(t, got)
}

// TestRemap: the NodeIds of the records of a server follow its NamespaceArray,
// once in a run.
func TestRemap(t *testing.T) {
	t.Parallel()
	addr := ServerAddress{Address: "opc.tcp://ac:4840"}
	old := []string{"http://opcfoundation.org/UA/", "urn:x", "urn:y", "urn:gone", ""}
	cur := []string{"http://opcfoundation.org/UA/", "urn:z", "urn:x", "urn:y"}
	mk := func(ns uint16, class Ownership, nsa []string) *record {
		return &record{EndpointRecord: EndpointRecord{FunctionalEntity: ua.NewStringNodeID(ns, "fe"), NodeID: ua.NewStringNodeID(ns, "ep"), Name: "n", Class: class},
			addr: addr, acNode: ua.NewStringNodeID(ns, "ac"), nsa: nsa}
	}
	run1 := func(recs ...*record) (*run, *target) {
		x := &run{m: &Manager{log: callback.NewLogger(slog.New(slog.DiscardHandler))}, s: &set{records: map[string]*record{}}, r: &Run{}}
		for _, r := range recs {
			x.s.records[recordKey(r.addr, r.FunctionalEntity, r.Name)] = r
		}
		tg := testTarget(&refSession{})
		tg.nsa = cur
		x.remap(tg)
		return x, tg
	}
	a, b := mk(1, KnownOwned, old), mk(2, TakenPreconfigured, old)
	x, tg := run1(a, b)
	require.Equal(t, ua.NewStringNodeID(2, "fe"), a.FunctionalEntity)
	require.Equal(t, ua.NewStringNodeID(2, "ep"), a.NodeID)
	require.Equal(t, ua.NewStringNodeID(2, "ac"), a.acNode)
	require.Equal(t, ua.NewStringNodeID(3, "ep"), b.NodeID)
	require.Equal(t, cur, a.nsa)
	require.Equal(t, map[string]*record{recordKey(addr, a.FunctionalEntity, "n"): a, recordKey(addr, b.FunctionalEntity, "n"): b}, x.s.records)
	tg.nsa = old
	x.remap(tg)
	require.Equal(t, cur, a.nsa, "once")

	// Other servers, records that are not closable, and those of a namespace
	// the server does not have, or without a URI, stay.
	other, held, none, gone, empty := mk(1, KnownOwned, old), mk(1, Unresolved, old), mk(1, KnownOwned, nil), mk(3, KnownOwned, old), mk(4, KnownOwned, old)
	other.addr.Address, held.Name, none.Name = "opc.tcp://other", "held", "none"
	x, _ = run1(other, held, none, gone, empty)
	for _, r := range []*record{other, held, gone, empty} {
		require.Equal(t, old, r.nsa)
	}
	require.Len(t, x.s.records, 5)

	// Two of one key: none is mapped.
	a, gone = mk(2, KnownOwned, old), mk(3, KnownOwned, old)
	x, tg = run1(a, gone)
	require.Equal(t, old, a.nsa)
	require.ElementsMatch(t, []*record{a, gone}, slices.Collect(maps.Values(x.s.records)))

	// Such a record is not that of the endpoint with its key.
	fe := ua.NewStringNodeID(3, "fe")
	s := &refSession{refs: map[string][]*ua.ReferenceDescription{fe.String(): {{NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(3, "folder"), "", 0),
		BrowseName: &ua.QualifiedName{NamespaceIndex: 4, Name: "ConnectionEndpoints"}, NodeClass: ua.NodeClassObject}}}}
	tg.sess, tg.idx = s, map[string]uint16{fxacid.NamespaceURI: 4}
	ep := &epRun{x: x, fe: fe, e: &endpoint{conf: &uafx.ConnectionEndpointConfigurationConf{Name: "n"}}, param: &uafx.PubSubConnectionEndpointParameter{}}
	x.scan(context.Background(), &acRun{addr: addr, t: tg, eps: []*epRun{ep}})
	require.Equal(t, Unverified, gone.Class)
	require.Equal(t, KnownOwned, gone.stored)
	require.Equal(t, int64(KnownOwned), storedOf(gone).Class)
	require.Equal(t, KnownOwned, a.Class)
	require.Len(t, x.res.Unresolved, 1)
	require.True(t, ep.failed())
}

// TestMonitorNamespaces: the Status is read of the endpoint where it is now.
func TestMonitorNamespaces(t *testing.T) {
	t.Parallel()
	s, _, _ := newEndpoint(nil, &uafx.RelatedEndpoint{})
	m := newManager(t, Options{Dialer: dialerOf{s}})
	for _, tc := range []struct {
		nsa []string
		ns  uint16
		ok  bool
	}{{nil, 3, true}, {incNSA, 3, true}, {[]string{"", "urn:x"}, 1, true}, {[]string{"", "urn:gone"}, 1, false}} {
		rec := &record{addr: ServerAddress{Address: "opc.tcp://ac:4840"}, nsa: tc.nsa}
		rec.NodeID = ua.NewStringNodeID(tc.ns, "ep")
		st, ok, err := m.readStatus(context.Background(), rec)
		require.Equal(t, tc.ok, err == nil, "%v", err)
		require.Equal(t, tc.ok, ok)
		if ok {
			require.Equal(t, uafx.ConnectionEndpointStatus(2), st)
		}
	}
}

// TestEnableUnresolved: an AutomationComponent without its Methods is a failure
// of the endpoints to enable.
func TestEnableUnresolved(t *testing.T) {
	t.Parallel()
	s, _, n := newEndpoint(nil, &uafx.RelatedEndpoint{})
	m := newManager(t, Options{Dialer: dialerOf{s}})
	rec := &record{EndpointRecord: EndpointRecord{NodeID: n, Class: KnownOwned}, addr: ServerAddress{Address: "opc.tcp://ac:4840"}, acNode: ua.NewStringNodeID(3, "ac"), nsa: incNSA}
	x := &run{m: m, s: &set{records: map[string]*record{"k": rec}}, r: &Run{}, cfg: &Config{}}
	x.enableRecords(context.Background(), []*record{rec})
	require.Len(t, x.res.Failures, 1)
	require.Equal(t, KnownOwned, rec.Class)

	// What a Read does not answer was not read.
	_, err := observeEndpoint(context.Background(), testTarget(&shortReads{}), n, incAC, nil)
	require.ErrorContains(t, err, "0 results")
	require.Equal(t, Unverified, unread(proof{}, err).class)
}

type dialerOf struct{ s Session }

func (d dialerOf) Dial(context.Context, ServerAddress) (Session, error) { return d.s, nil }

func (s *endpointSession) NamespaceArray(context.Context) ([]string, error) { return incNSA, nil }
