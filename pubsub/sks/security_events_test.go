// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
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

// TestReportNothing: without a runtime nothing is reported.
func TestReportNothing(t *testing.T) {
	report(nil, "sg", nil, pubsub.DropRefused, errors.New("x"))
}
