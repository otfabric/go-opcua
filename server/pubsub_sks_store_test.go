// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sksstore"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// TestSKS_Store: the SecurityGroups, push targets and folders of an SKS that
// the Methods add are in the address space of the next server, and a Method
// the store refuses is Bad_InternalError and changes nothing.
func TestSKS_Store(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := storetest.NewFaulty(&fxstore.MemoryStore{})
	start := func() *pushSKS {
		t.Helper()
		st, err := sksstore.Open(ctx, backend, sksstore.Options{Owner: "urn:sks"})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = st.Close() })
		ks, err := pubsubsec.OpenKeyService(ctx, st)
		require.NoError(t, err)
		p, err := pubsubsec.NewKeyPusher(ks, pubsubsec.KeyPusherConfig{Dial: noDial, Store: st})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = p.Close() })
		return &pushSKS{sksServer: startSKSWith(t, ks, []server.SKSOption{server.SKSKeyPusher(p)}), ks: ks, p: p}
	}
	s := start()
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	plant := addFolder(t, alice, groupsID, "plant")
	res := call(t, alice, plant, folderAddID, "g", 60_000.0, pubsubsec.PolicyURIAes128CTR, uint32(2), uint32(1))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	g := res.OutputArguments[1].Value().(*ua.NodeID)
	folder := call(t, alice, ns0(25440), addPushFolderID, "f").OutputArguments[0].Value().(*ua.NodeID)
	target := addTarget(t, alice, folder, "urn:t")
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, results(t, call(t, alice, target, connectID, []*ua.NodeID{g})))
	before, err := s.ks.GetSecurityKeys("g", 0, 10)
	require.NoError(t, err)

	refused := func(obj, method *ua.NodeID, args ...any) {
		t.Helper()
		backend.FailApply(storetest.FailNotCommitted)
		require.Equal(t, ua.StatusBadInternalError, call(t, alice, obj, method, args...).StatusCode, method.String())
	}
	refused(plant, folderAddID, "h", 60_000.0, pubsubsec.PolicyURIAes128CTR, uint32(2), uint32(1))
	refused(g, rotateID) // before the keys are withdrawn
	refused(plant, folderRemoveID, g)
	refused(groupsID, removeFolderID, plant)
	refused(g, invalidateID)
	// ForceKeyRotation of withdrawn keys is Bad_InvalidState.
	require.Equal(t, ua.StatusBadInvalidState, call(t, alice, g, rotateID).StatusCode)
	refused(folder, addTargetID, targetArgs("urn:u")...)
	refused(folder, removeTargetID, target)
	refused(ns0(25440), addPushFolderID, "e")
	backend.FailApply(storetest.FailNotCommitted)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInternalError}, results(t, call(t, alice, target, disconnectID, []*ua.NodeID{g})))

	// The refused InvalidateKeys and removal withdrew the keys.
	_, err = s.ks.GetSecurityKeys("g", 0, 10)
	require.ErrorIs(t, err, pubsubsec.ErrKeysWithdrawn)
	s = start()
	alice = connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	for _, n := range []*ua.NodeID{plant, g, folder, target} {
		require.NotNil(t, s.srv.Node(n), n.String())
	}
	require.Equal(t, []string{"g"}, s.p.PushTargets()[0].SecurityGroups)
	after, err := s.ks.GetSecurityKeys("g", 0, 10)
	require.NoError(t, err)
	// After the reservation, as many again and 1 (a restart at once).
	require.Equal(t, before.FirstTokenID+3+2*pubsubsec.DefaultReservedTokenIDs, after.FirstTokenID)
	require.Equal(t, ua.StatusOK, call(t, alice, groupsID, removeFolderID, plant).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, alice, folder, removeTargetID, target).StatusCode)
	s = start()
	require.Empty(t, s.ks.SecurityGroups())
	require.Empty(t, s.p.PushTargets())
	require.NotNil(t, s.srv.Node(folder))
}
