// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bind and resolve are requests of their own.
func (r *historyCPRegistry) bind(sessionAuth string, providerCP []byte) []byte {
	return r.begin(sessionAuth).bind(providerCP, 0)
}

func (r *historyCPRegistry) resolve(sessionAuth string, outer []byte) ([]byte, ua.StatusCode) {
	cp, st := r.begin(sessionAuth).resume(outer)
	return cp.provider, st
}

func TestHistoryCPRegistry_Empty(t *testing.T) {
	reg := newHistoryCPRegistry(nil)
	assert.Empty(t, reg.bind("s", nil))
	assert.Empty(t, reg.bind("s", []byte{}))
	inner, st := reg.resolve("s", nil)
	assert.Equal(t, ua.StatusOK, st)
	assert.Nil(t, inner)
	assert.Equal(t, ua.StatusOK, reg.release("s", nil))
	reg.releaseSession("")
	outer := reg.bind("s", []byte("x"))
	assert.Equal(t, ua.StatusOK, reg.release("s", outer), "without a provider to tell")
}

func TestHistoryCPRegistry_ResolveUnknownAndOneShot(t *testing.T) {
	reg := newHistoryCPRegistry(nil)
	_, st := reg.resolve("s", []byte("unknown"))
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, st)

	outer := reg.bind("s", []byte("provider"))
	inner, st := reg.resolve("s", outer)
	require.Equal(t, ua.StatusOK, st)
	assert.Equal(t, []byte("provider"), inner)

	_, st = reg.resolve("s", outer)
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, st)
}

func TestHistoryCPRegistry_ReleaseCallsOnRelease(t *testing.T) {
	var got []byte
	reg := newHistoryCPRegistry(func(cp []byte) { got = append([]byte(nil), cp...) })
	outer := reg.bind("s", []byte("inner-bytes"))
	// Another session can neither release nor use it.
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, reg.release("other", outer))
	assert.Nil(t, got)
	assert.Equal(t, ua.StatusOK, reg.release("s", outer))
	assert.Equal(t, []byte("inner-bytes"), got)
	_, st := reg.resolve("s", outer)
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, st)
	// Released twice, or never issued.
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, reg.release("s", outer))
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, reg.release("s", []byte("unknown")))
}

func TestHistoryCPRegistry_BindCopiesProvider(t *testing.T) {
	reg := newHistoryCPRegistry(nil)
	provider := []byte("abcd")
	outer := reg.bind("s", provider)
	provider[0] = 'Z'
	inner, st := reg.resolve("s", outer)
	require.Equal(t, ua.StatusOK, st)
	assert.Equal(t, []byte("abcd"), inner)
}

// TestHistoryCPRegistry_Limit: a session holds at most
// maxHistoryContinuationPoints, and points of other sessions are not freed for
// its own (Part 4 §7.9).
func TestHistoryCPRegistry_Limit(t *testing.T) {
	var released [][]byte
	reg := newHistoryCPRegistry(func(cp []byte) { released = append(released, cp) })
	other := reg.bind("other", []byte("other"))
	var outer [][]byte
	for i := range maxHistoryContinuationPoints {
		outer = append(outer, reg.bind("s", []byte{byte(i)}))
	}
	require.Empty(t, released)
	reg.bind("s", []byte("new"))
	require.Equal(t, [][]byte{{0}}, released, "the oldest of the session")
	_, st := reg.resolve("s", outer[0])
	require.Equal(t, ua.StatusBadContinuationPointInvalid, st)
	_, st = reg.resolve("s", outer[1])
	require.Equal(t, ua.StatusOK, st)
	_, st = reg.resolve("other", other)
	require.Equal(t, ua.StatusOK, st)
	reg.releaseSession("s")
	require.Len(t, released, maxHistoryContinuationPoints)
	require.Equal(t, 0, reg.cps.len())
}

// cpProvider is a HistoryProvider whose reads all go on. It answers those of
// the node bad with a Bad status.
type cpProvider struct {
	held, read map[string]bool
	n          int
	bad        *ua.NodeID
}

func (p *cpProvider) ReadRaw(nodeID *ua.NodeID, _, _ time.Time, _ uint32, _ bool, cp []byte) (*ua.HistoryReadResult, error) {
	if len(cp) > 0 {
		p.read[string(cp)] = true
	}
	if nodeID.StringID() == "nothing" {
		return nil, nil
	}
	if nodeID.Equal(p.bad) {
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadNoData}, nil
	}
	delete(p.held, string(cp))
	p.n++
	next := fmt.Sprint("cp", p.n)
	p.held[next] = true
	return &ua.HistoryReadResult{StatusCode: ua.StatusOK, ContinuationPoint: []byte(next), HistoryData: ua.NewExtensionObject(&ua.HistoryData{})}, nil
}

func (p *cpProvider) ReleaseContinuation(cp []byte) { delete(p.held, string(cp)) }

func (p *cpProvider) ReadAtTime(*ua.NodeID, []time.Time, bool) (*ua.HistoryReadResult, error) {
	return &ua.HistoryReadResult{StatusCode: ua.StatusOK, HistoryData: ua.NewExtensionObject(&ua.HistoryData{})}, nil
}

// TestHistoryRead_ContinuationPoints: the points of a HistoryRead by Part 4
// §7.9. Operations that go on always may, operations that begin free the
// points of earlier requests, and no more than the maximum is used by one
// response. The provider holds no point the server does not.
func TestHistoryRead_ContinuationPoints(t *testing.T) {
	srv := newTestServer()
	r := recordLimits(srv)
	ns, _ := addTestNamespace(srv)
	good, bad := ua.NewStringNodeID(ns.ID(), "good"), ua.NewStringNodeID(ns.ID(), "bad")
	p := &cpProvider{held: map[string]bool{}, read: map[string]bool{}, bad: bad}
	srv.SetHistorian(p)
	svc := &AttributeService{srv: srv}
	sess, hdr := activatedSession(t, srv)

	read := func(details any, nodes ...*ua.HistoryReadValueID) (cps [][]byte, st []ua.StatusCode) {
		t.Helper()
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{RequestHeader: hdr,
			HistoryReadDetails: ua.NewExtensionObject(details), NodesToRead: nodes}, 1)
		require.NoError(t, err)
		for _, r := range resp.(*ua.HistoryReadResponse).Results {
			cps, st = append(cps, r.ContinuationPoint), append(st, r.StatusCode)
		}
		require.Len(t, p.held, srv.historyCPs.cps.len())
		return cps, st
	}
	raw := &ua.ReadRawModifiedDetails{StartTime: time.Now().Add(-time.Hour), EndTime: time.Now(), NumValuesPerNode: 1}
	begin := &ua.HistoryReadValueID{NodeID: good}
	again := func(cp []byte) *ua.HistoryReadValueID {
		return &ua.HistoryReadValueID{NodeID: good, ContinuationPoint: cp}
	}

	// A provider without an answer.
	_, st := read(raw, &ua.HistoryReadValueID{NodeID: ua.NewStringNodeID(ns.ID(), "nothing")})
	require.Equal(t, []ua.StatusCode{ua.StatusBadHistoryOperationUnsupported}, st)

	// More operations than points: the rest is Bad_NoContinuationPoints.
	many := make([]*ua.HistoryReadValueID, maxHistoryContinuationPoints+2)
	for i := range many {
		many[i] = begin
	}
	cps, st := read(raw, many...)
	require.Equal(t, ua.StatusOK, st[maxHistoryContinuationPoints-1])
	require.Equal(t, ua.StatusBadNoContinuationPoints, st[maxHistoryContinuationPoints])
	require.Equal(t, ua.StatusBadNoContinuationPoints, st[maxHistoryContinuationPoints+1])
	requireLimit(t, srv, r, LimitContinuationPointRejected, "", 2)
	require.Equal(t, maxHistoryContinuationPoints, srv.ResourceUsage().HistoryContinuationPoints)
	cps = cps[:maxHistoryContinuationPoints]

	// All of them go on at once, behind one that begins.
	all := []*ua.HistoryReadValueID{begin}
	for _, cp := range cps {
		all = append(all, again(cp))
	}
	next, st := read(raw, all...)
	require.Equal(t, ua.StatusBadNoContinuationPoints, st[0])
	for i := range cps {
		require.Equal(t, ua.StatusOK, st[i+1])
	}
	cps = next[1:]

	// A request that begins one frees the oldest, also ahead of one that goes
	// on.
	next, st = read(raw, begin, again(cps[0]), again(cps[0]), again([]byte("unknown")))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusBadContinuationPointInvalid, ua.StatusBadContinuationPointInvalid}, st)
	requireLimit(t, srv, r, LimitContinuationPointEvicted, "", 1)
	_, st = read(raw, again(cps[1]))
	require.Equal(t, ua.StatusBadContinuationPointInvalid, st[0])

	// A point whose operation fails, or is of another kind, is freed.
	_, st = read(raw, &ua.HistoryReadValueID{NodeID: bad, ContinuationPoint: next[0]})
	require.Equal(t, ua.StatusBadNoData, st[0])
	_, st = read(&ua.ReadAtTimeDetails{}, again(next[1]))
	require.Equal(t, ua.StatusOK, st[0])
	_, st = read(raw, again(next[1]))
	require.Equal(t, ua.StatusBadContinuationPointInvalid, st[0])
	srv.cfg.accessController = denyController{read: good}
	_, st = read(raw, again(cps[2]))
	require.Equal(t, ua.StatusBadUserAccessDenied, st[0])

	srv.sessionRemoved(sess, SessionTimedOut)
	require.Empty(t, p.held)
}
