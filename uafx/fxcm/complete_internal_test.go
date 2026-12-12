// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/stretchr/testify/require"
)

// pagedSession is a refSession whose Browse returns a continuation point.
type pagedSession struct{ refSession }

func (s *pagedSession) Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	res, err := s.refSession.Browse(ctx, req)
	if err == nil {
		res.Results[0].ContinuationPoint = []byte{1}
	}
	return res, err
}

// TestIncompleteBrowse: what the first response of a Browse does not have is not
// absent.
func TestIncompleteBrowse(t *testing.T) {
	ctx := context.Background()
	tg := testTarget(&pagedSession{})
	tg.idx[fxacid.NamespaceURI], tg.idx[fxdataid.NamespaceURI] = 4, 5
	n := ua.NewStringNodeID(2, "n")
	_, err := tg.children(ctx, n)
	require.ErrorIs(t, err, ua.StatusBadTooManyMatches)
	_, err = parentOf(ctx, tg, n, 1)
	require.ErrorIs(t, err, ua.StatusBadTooManyMatches)
	_, err = readActual(ctx, tg, n)
	require.ErrorIs(t, err, ua.StatusBadTooManyMatches)
	_, _, _, err = methodsOf(ctx, tg, n)
	require.ErrorIs(t, err, ua.StatusBadTooManyMatches)
}

// TestRemoteValuesLoad: what a server returns and a record holds is valid when
// the record is loaded.
func TestRemoteValuesLoad(t *testing.T) {
	nsa := []string{"http://opcfoundation.org/UA/", "urn:a"}
	for _, n := range []*ua.NodeID{
		ua.NewStringNodeID(0, "a;b"), ua.NewStringNodeID(0, "ns=1;s=x"), ua.NewStringNodeID(1, "a;b;c"), ua.NewNumericNodeID(0, 85),
		ua.NewStringNodeID(9, "a;b"), ua.NewByteStringNodeID(0, []byte{1, 2}), ua.NewGUIDNodeID(0, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"),
	} {
		for _, array := range [][]string{nsa, nil} {
			got, err := unqualify(qualify(n, array), array)
			require.NoError(t, err, "%v", n)
			require.True(t, n.Equal(got), "%v: %v", n, got)
		}
	}

	ctx := context.Background()
	s := &refSession{refs: map[string][]*ua.ReferenceDescription{}}
	tg := testTarget(s)
	tg.idx[fxacid.NamespaceURI] = 4
	n := ua.NewStringNodeID(2, "ep")
	for _, name := range []string{"Mode", "InputVariables", "OutputVariables", "IsPersistent", "CleanupTimeout", "RelatedEndpoint"} {
		s.refs[n.String()] = append(s.refs[n.String()], &ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(2, name), "", 0),
			BrowseName: &ua.QualifiedName{NamespaceIndex: 4, Name: name}, IsForward: true})
	}
	s.values = map[string]any{"Mode": int32(1), "IsPersistent": true, "CleanupTimeout": math.NaN()}
	_, err := readActual(ctx, tg, n)
	require.ErrorContains(t, err, "CleanupTimeout")

	// A URI that is empty does not name a namespace.
	for _, array := range [][]string{{"http://opcfoundation.org/UA/", "", "urn:a", ""}, {"", "urn:a"}} {
		keys := map[string]bool{}
		for i := range array {
			n := ua.NewNumericNodeID(uint16(i), 85)
			q := qualify(n, array)
			got, err := unqualify(q, array)
			require.NoError(t, err)
			require.True(t, n.Equal(got), "%v: %v", n, got)
			require.False(t, keys[q.String()])
			keys[q.String()] = true
		}
	}

	// An endpoint whose CleanupTimeout is not a number is decided.
	fe, folder := ua.NewStringNodeID(2, "fe"), ua.NewStringNodeID(2, "folder")
	ref := func(name string, to *ua.NodeID) *ua.ReferenceDescription {
		return &ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(to, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: 4, Name: name},
			NodeClass: ua.NodeClassObject, IsForward: true}
	}
	s.refs[fe.String()] = []*ua.ReferenceDescription{ref("ConnectionEndpoints", folder)}
	s.refs[folder.String()] = []*ua.ReferenceDescription{ref("ep", n)}
	tg.nsa = []string{"http://opcfoundation.org/UA/", "urn:x", "urn:a", "urn:b", fxacid.NamespaceURI}
	pr := proveReleased(ctx, tg, &record{EndpointRecord: EndpointRecord{FunctionalEntity: fe, NodeID: n, Name: "ep"}, nsa: tg.nsa})
	require.Equal(t, proof{class: Unresolved, node: n, why: pr.why}, pr)
	require.Contains(t, pr.why, "CleanupTimeout")
}

// TestRecordsWrite: a record that a load would refuse is not written as it is.
func TestRecordsWrite(t *testing.T) {
	st := decodeState(encodeState(t, semanticState(t)))
	p := &persistence{m: &Manager{}, gen: 3}
	p.m.log = callback.NewLogger(slog.New(slog.DiscardHandler))
	p.m.runs.Store(5)
	for k, e := range st.eps {
		rec := func() *record {
			r := e.record()
			r.Class, r.stored = KnownOwned, KnownOwned
			return r
		}
		r := rec()
		_, err := p.encodeEndpoint(k, r)
		require.NoError(t, err)
		require.Equal(t, KnownOwned, r.Class)

		// What was read makes it one that a load refuses: it is written
		// without it, Unresolved.
		r = rec()
		r.param, r.server = storedParam{Set: true, CleanupTimeout: math.NaN()}, serverEvidence{Source: identityAuthenticated}
		_, err = p.encodeEndpoint(k, r)
		require.ErrorIs(t, err, errRecord)
		require.Equal(t, KnownOwned, r.Class)
		v, err := p.encodeOutcome(k, r)
		require.NoError(t, err)
		require.Equal(t, Unresolved, r.Class)
		var got epStored
		require.NoError(t, decodeRecord(v, &got))
		require.NoError(t, got.check(k, countersRecord{Generation: 3, RunID: 5}))
		require.Equal(t, int64(Unresolved), got.Class)

		// One that is of a later run is not written.
		r = rec()
		r.Run = 6
		_, err = p.encodeOutcome(k, r)
		require.ErrorIs(t, err, errRecord)
	}
}

// TestRecordsRefused: what a load would refuse is not written by a run, a
// verification or Settle, and nothing is sent for it.
func TestRecordsRefused(t *testing.T) {
	mem := &fxstore.MemoryStore{}
	m := offlineManager(t, Options{Store: mem, Verify: VerifyOptions{Manual: true}})
	cfg, err := m.Add(named("s"))
	require.NoError(t, err)
	s := m.lookup(cfg.Key())
	m.runs.Store(1)
	nsa := []string{"http://opcfoundation.org/UA/", "urn:x"}
	ep := EndpointRef{Connection: "c", Endpoint: 1}
	addr := ServerAddress{Address: "opc.tcp://x"}
	// Of a run after the counters.
	rec := &record{EndpointRecord: EndpointRecord{Set: cfg.Key(), Endpoint: ep, FunctionalEntity: ua.NewStringNodeID(1, "fe"), Name: "n",
		NodeID: ua.NewStringNodeID(1, "ep"), Run: 2, Class: KnownOwned}, addr: addr, nsa: nsa}
	rk := recordKey(addr, rec.FunctionalEntity, rec.Name)
	s.records[rk] = rec
	x := &run{m: m, s: s, r: &Run{key: cfg.Key(), id: 1}, cfg: cfg, gen: s.gen, fp: s.fp}
	require.NoError(t, x.startJournal())
	k, err := x.intend(&callRecord{Kind: callClose, Address: addr.Address, Namespaces: nsa, Nodes: []*qualifiedID{qualify(rec.NodeID, nsa)}, Prior: []int64{int64(KnownOwned)}})
	require.NoError(t, err)
	_, err = x.intend(&callRecord{Kind: 9})
	require.ErrorContains(t, err, "the call kind 9")
	stored := func() []string {
		t.Helper()
		st, err := mem.Load(context.Background())
		require.NoError(t, err)
		var keys []string
		for k := range st {
			if strings.Contains(k, "/ep/") || strings.Contains(k, "/call/") {
				keys = append(keys, k)
			}
		}
		return keys
	}
	require.Len(t, stored(), 1)

	x.sync([]string{k}, touched{rk: epKeyOf(cfg.Key(), rec)}, false)
	require.Len(t, stored(), 1, "the intent stays, and the record is not written")
	require.Equal(t, Unresolved, rec.Class)
	require.True(t, x.retained(k))
	require.Len(t, x.res.Failures, 1)

	require.ErrorIs(t, m.Settle(cfg.Key(), ep, SettleOwned), errRecord)
	require.Equal(t, Unresolved, rec.Class)

	rec.Class = Unverified
	tg := testTarget(&refSession{})
	tg.nsa = nsa
	require.NoError(t, m.applyVerdicts(&work{s: s}, tg, []verdict{{rk: rk, rec: rec, p: proof{class: KnownOwned, node: rec.NodeID}}}, nil))
	require.Same(t, rec, s.records[rk])
	require.Equal(t, Unverified, rec.Class)
}

// TestCleanupTimeoutNumber: a CleanupTimeout that is not a number is refused.
func TestCleanupTimeoutNumber(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		c := named("s")
		c.Connections[0].Endpoint1.IsPersistent, c.Connections[0].Endpoint1.CleanupTimeout = persistent, math.NaN()
		_, err := NewConfig(c)
		require.ErrorContains(t, err, "CleanupTimeout")
	}
}
