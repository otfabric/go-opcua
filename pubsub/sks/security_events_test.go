// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// keyEvents records the security events of a runtime.
type keyEvents struct {
	mu     sync.Mutex
	events []pubsub.SecurityEvent
}

func (r *keyEvents) ObserveSecurity(e pubsub.SecurityEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *keyEvents) all() []pubsub.SecurityEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]pubsub.SecurityEvent(nil), r.events...)
}

// TestKeySourceReportsTo: the GetSecurityKeys calls of a KeySource are
// reported to the SecurityObserver of the runtime it names, without the
// keys.
func TestKeySourceReportsTo(t *testing.T) {
	rec := &keyEvents{}
	rt, err := pubsub.New(nil, pubsub.WithSecurityObserver(rec, pubsub.SecurityObserverOptions{FlushInterval: time.Hour}))
	require.NoError(t, err)
	ctx := context.Background()

	_, err = NewKeySource(ctx, Config{SecurityGroupID: "sg", ReportTo: rt, Dial: func(context.Context) (*opcua.Client, error) {
		return nil, errors.New("down")
	}})
	require.Error(t, err)

	ks := newKeyService(t, time.Hour, 2)
	s := startSKS(t, ks)
	c := connect(t, s.url, false)
	_, err = NewKeySource(ctx, Config{SecurityGroupID: "nope", Client: c, ReportTo: rt})
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	src, err := NewKeySource(ctx, Config{SecurityGroupID: "sg", Client: c, ReportTo: rt, RequestedKeyCount: 2})
	require.NoError(t, err)
	require.NoError(t, src.Close())
	require.NoError(t, rt.Close())

	got := rec.all()
	require.Len(t, got, 3)
	require.Equal(t, pubsub.SecurityKeysRefused, got[0].Kind)
	require.Equal(t, pubsub.DropUnreachable, got[0].Reason)
	require.Equal(t, "sg", got[0].Keys.SecurityGroupID)
	require.Equal(t, ua.StatusBad, got[0].Status)
	require.Equal(t, pubsub.SecurityKeysRefused, got[1].Kind)
	require.Equal(t, pubsub.DropRefused, got[1].Reason)
	require.Equal(t, ua.StatusBadNotFound, got[1].Status)
	require.Equal(t, "nope", got[1].Keys.SecurityGroupID)
	want, err := ks.GetSecurityKeys("sg", 0, 2)
	require.NoError(t, err)
	require.Equal(t, pubsub.SecurityKeysReceived, got[2].Kind)
	require.Equal(t, ua.StatusOK, got[2].Status)
	require.Equal(t, want.FirstTokenID, got[2].FirstTokenID)
	require.Equal(t, uint64(len(want.Keys)), got[2].Count)
	require.Equal(t, want.SecurityPolicyURI, got[2].SecurityPolicyURI)
}

// TestKeySourceReportsMalformedResponse: a GetSecurityKeys response that
// does not match the declaration of the Method (Part 14 §8.3.2), here one
// without keys, is reported as refused with DropDecode.
func TestKeySourceReportsMalformedResponse(t *testing.T) {
	rec := &keyEvents{}
	rt, err := pubsub.New(nil, pubsub.WithSecurityObserver(rec, pubsub.SecurityObserverOptions{FlushInterval: time.Hour}))
	require.NoError(t, err)
	// An SKS whose GetSecurityKeys answers without keys.
	s := startSKS(t, newKeyService(t, time.Hour, 2), func(srv *server.Server) {
		srv.RegisterMethod(publishSubscribe, getSecurityKeys, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return []*ua.Variant{ua.MustVariant(security.PolicyURIAes128CTR), ua.MustVariant(uint32(1)), ua.MustVariant([][]byte{}),
				ua.MustVariant(1000.0), ua.MustVariant(1000.0)}, ua.StatusOK
		})
	})
	c := connect(t, s.url, false)
	ctx := context.Background()

	_, err = NewKeySource(ctx, Config{SecurityGroupID: "sg", Client: c, ReportTo: rt})
	require.ErrorIs(t, err, ErrBadResponse)
	require.NoError(t, rt.Close())
	got := rec.all()
	require.Len(t, got, 1)
	require.Equal(t, pubsub.SecurityKeysRefused, got[0].Kind)
	require.Equal(t, pubsub.DropDecode, got[0].Reason)
	require.Equal(t, ua.StatusBad, got[0].Status)
	require.Equal(t, "sg", got[0].Keys.SecurityGroupID)
	require.Zero(t, got[0].Count)
}

// TestReportNothing: a KeySource without ReportTo builds and reports no
// event, and spends nothing on one, for a fetch that succeeded and for one
// that failed.
func TestReportNothing(t *testing.T) {
	s := &KeySource{cfg: Config{SecurityGroupID: "sg"}}
	r := &Result{Keys: [][]byte{{1}}, FirstTokenID: 1}
	var refused error = ua.StatusBadNotFound
	s.report(r, "", nil)
	s.report(nil, pubsub.DropRefused, refused)
	if raceEnabled {
		t.Skip("allocation counts differ under the race detector")
	}
	require.Zero(t, testing.AllocsPerRun(100, func() {
		s.report(r, "", nil)
		s.report(nil, pubsub.DropRefused, refused)
	}))
}

// TestPullerReportsOnlyWithObserver: the Puller has its KeySources report
// the GetSecurityKeys calls to its runtime only when the runtime has a
// SecurityObserver. Without one no event is built, for the fetch that fails
// (the first SKS is down) and for the one that succeeds.
func TestPullerReportsOnlyWithObserver(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	require.NoError(t, ks.AddSecurityGroup(security.SecurityGroupConfig{SecurityGroupID: "rd", SecurityPolicyURI: security.PolicyURIAes128CTR, KeyLifetime: time.Hour}))
	s := startSKS(t, ks)
	for _, observed := range []bool{false, true} {
		t.Run(fmt.Sprintf("observer=%v", observed), func(t *testing.T) {
			rec := &keyEvents{}
			var opts []pubsub.Option
			if observed {
				opts = append(opts, pubsub.WithSecurityObserver(rec, pubsub.SecurityObserverOptions{FlushInterval: time.Hour}))
			}
			rt, err := pubsub.New(securedConfig(pullEndpoint("opc.tcp://127.0.0.1:1"), pullEndpoint(s.url)), opts...)
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = rt.Close() })
			p, err := NewPuller(rt, PullerOptions{Dial: testDialer(t).Dial})
			require.NoError(t, err)
			cleanup.Register(t, func() { _ = p.Close() })
			require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 2 }, 20*time.Second, 10*time.Millisecond)
			p.mu.Lock()
			var reportTo []*pubsub.PubSub
			for _, g := range []string{"rd", "sg"} {
				reportTo = append(reportTo, p.sources[g].cfg.ReportTo)
			}
			p.mu.Unlock()
			require.NoError(t, p.Close())
			require.NoError(t, rt.Close())

			got := map[string][]pubsub.SecurityEventKind{}
			for _, e := range rec.all() {
				got[e.Keys.SecurityGroupID] = append(got[e.Keys.SecurityGroupID], e.Kind)
			}
			if !observed {
				require.Equal(t, []*pubsub.PubSub{nil, nil}, reportTo)
				require.Empty(t, got)
				return
			}
			require.Equal(t, []*pubsub.PubSub{rt, rt}, reportTo)
			want := []pubsub.SecurityEventKind{pubsub.SecurityKeysRefused, pubsub.SecurityKeysReceived}
			require.Equal(t, map[string][]pubsub.SecurityEventKind{"rd": want, "sg": want}, got)
		})
	}
}
