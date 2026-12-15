// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubStoreBusy: while a change holds the PubSub transaction, across
// the PubSubConfigurationStore, the others wait for it at most WithStoreWait
// (ErrStoreBusy, Bad_ServerTooBusy over the wire) or until their context
// ended (Bad_Timeout), and change nothing; a note and the release of a hold
// are made in the background once the change ended.
func TestPubSubStoreBusy(t *testing.T) {
	t.Parallel()
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4854", 10, 1), &fakeStore{}, WithStoreWait(20*time.Millisecond))
	require.NoError(t, s.BuildPubSubModel())
	ctx, _ := pushCallerCtx(s, ua.MessageSecurityModeSignAndEncrypt, ua.RoleSecurityAdmin.NodeID(), ua.RoleConfigureAdmin.NodeID())
	release, err := s.HoldPubSubConfiguration()
	require.NoError(t, err)

	s.ps.txn.hold() // the change being written
	busy := func(name string, err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrStoreBusy, name)
		require.ErrorIs(t, err, ua.StatusBadServerTooBusy, name)
	}
	busy("ChangePubSubConfiguration", s.ChangePubSubConfiguration(func(*pubsub.PubSub) error {
		t.Error("the change runs")
		return nil
	}))
	busy("CheckPubSubConfigurationChange", s.CheckPubSubConfigurationChange())
	_, err = s.HoldPubSubConfiguration()
	busy("HoldPubSubConfiguration", err)
	busy("PersistPubSubConfiguration", s.PersistPubSubConfiguration(context.Background()))
	busy("publishRestored", s.publishRestored(context.Background()))
	busy("restorePubSub", s.restorePubSub())
	_, err = (&PubSubConfigurationUpdate{ChangesApplied: true, f: s.ps.model.file}).RevertMoves()
	busy("RevertMoves", err)
	require.Equal(t, ua.StatusBadServerTooBusy, (&SecurityKeyService{srv: s}).checkVersion())

	_, sc := s.UpdatePubSubConfiguration(ctx, &ua.PubSubConfiguration2DataType{}, true,
		[]*ua.PubSubConfigurationRefDataType{{ConfigurationMask: ua.PubSubConfigurationRefMaskElementAdd | ua.PubSubConfigurationRefMaskReferenceConnection}})
	require.Equal(t, ua.StatusBadServerTooBusy, sc, "UpdatePubSubConfiguration")
	_, sc = s.ps.model.file.reserve(ctx, "", 1, 1)
	require.Equal(t, ua.StatusBadServerTooBusy, sc, "ReserveIds")
	_, sc = s.ps.model.file.closeAndUpdate(ctx, nil, nil)
	require.Equal(t, ua.StatusBadServerTooBusy, sc, "CloseAndUpdate")
	_, sc = s.ps.model.change("t", func(context.Context, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		t.Error("the Method runs")
		return nil, ua.StatusOK
	})(ctx, nil, nil, nil)
	require.Equal(t, ua.StatusBadServerTooBusy, sc, "a Method of the model")
	ended, cancel := context.WithCancel(ctx)
	cancel()
	require.Equal(t, ua.StatusBadTimeout, s.beginPubSubCall(ended))
	require.ErrorIs(t, s.beginPubSub(ended), context.Canceled)

	s.notePubSub(ctx)
	require.True(t, s.ps.noting.Load(), "noted in the background")
	release(nil)
	require.Equal(t, 1, s.ps.holds, "released in the background")
	s.ps.txn.end()
	require.Eventually(t, func() bool {
		if !s.ps.txn.tryBegin() {
			return false
		}
		defer s.ps.txn.end()
		return s.ps.holds == 0 && !s.ps.noting.Load()
	}, 10*time.Second, time.Millisecond)
	release(nil) // once
	require.NoError(t, s.CheckPubSubConfigurationChange())
}

// TestPubSubCloseStoreBusy: Close waits for a write of the store in the
// background at most WithStoreWait.
func TestPubSubCloseStoreBusy(t *testing.T) {
	t.Parallel()
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4855", 10, 1), &fakeStore{}, WithStoreWait(20*time.Millisecond))
	done := s.ps.backgroundWrite()
	cleanup.Register(t, done)
	s.closePubSub()
	require.True(t, s.ps.closed.Load())
}

// TestPubSubCloseWaitsForWrite: Close waits for a write of the store in the
// background that ends within WithStoreWait.
func TestPubSubCloseWaitsForWrite(t *testing.T) {
	t.Parallel()
	s := versionedServer(t, versionedConfig("opc.udp://127.0.0.1:4856", 10, 1), &fakeStore{}, WithStoreWait(time.Minute))
	done := s.ps.backgroundWrite()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		s.closePubSub()
	}()
	require.Never(t, func() bool {
		select {
		case <-closed:
			return true
		default:
			return false
		}
	}, 50*time.Millisecond, time.Millisecond)
	done()
	<-closed
}
