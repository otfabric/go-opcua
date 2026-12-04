// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// limitPusher is a KeyPusher whose targets cannot be reached.
func limitPusher(t *testing.T, ks *KeyService) *KeyPusher {
	t.Helper()
	p, err := NewKeyPusher(ks, KeyPusherConfig{Dial: func(context.Context, PushTarget) (PushSession, error) {
		return nil, errors.New("no network")
	}})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	return p
}

// TestPushTargetCountBounded: a KeyPusher keeps 256 push targets by default.
// AddPushTarget of one more, also through UpdateConfiguration, is
// Bad_ResourceUnavailable and adds nothing; the targets there keep their
// SecurityGroups; RemovePushTarget frees a place.
func TestPushTargetCountBounded(t *testing.T) {
	ks := NewKeyService()
	require.NoError(t, ks.AddSecurityGroup(limitGroup("g")))
	p := limitPusher(t, ks)
	for i := range 256 {
		require.NoError(t, p.AddPushTarget(pushTestTarget(fmt.Sprintf("urn:t%d", i))))
	}
	_, err := p.ConnectSecurityGroup("urn:t0", "g")
	require.NoError(t, err)

	err = p.AddPushTarget(pushTestTarget("urn:over"))
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(err), "%v", err)
	_, ok := p.PushTarget("urn:over")
	require.False(t, ok)
	_, err = ks.UpdateConfiguration(p, ConfigurationUpdate{AddTargets: []StoredTarget{{PushTarget: pushTestTarget("urn:over")}}})
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(err), "%v", err)
	require.Len(t, p.PushTargets(), 256)
	s, ok := p.PushTarget("urn:t0")
	require.True(t, ok)
	require.Equal(t, []string{"g"}, s.SecurityGroups)

	require.NoError(t, p.RemovePushTarget("urn:t1"))
	require.NoError(t, p.AddPushTarget(pushTestTarget("urn:over")))
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(p.AddPushTarget(pushTestTarget("urn:over2"))))
	_, err = ks.UpdateConfiguration(p, ConfigurationUpdate{RemoveTargets: []string{"urn:t2"},
		AddTargets: []StoredTarget{{PushTarget: pushTestTarget("urn:over2")}}})
	require.NoError(t, err, "a removal frees a place in the same update")
}

// TestPushTargetFolderCountBounded: a KeyPusher keeps 256 push target folders
// by default, every folder of a path counted. AddFolder, and AddPushTarget in
// a new folder, above it are Bad_ResourceUnavailable; RemoveFolder frees
// places.
func TestPushTargetFolderCountBounded(t *testing.T) {
	ks := NewKeyService()
	p := limitPusher(t, ks)
	for i := range 128 {
		require.NoError(t, p.AddFolder(fmt.Sprintf("f%d", i), "sub"))
	}
	require.Len(t, p.Folders(), 256)
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(p.AddFolder("over")))
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(p.AddFolder("f0", "sub", "deeper")))
	in := pushTestTarget("urn:in-new-folder")
	in.Folder = []string{"new"}
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(p.AddPushTarget(in)))
	in.Folder = []string{"f0", "sub"}
	require.NoError(t, p.AddPushTarget(in), "an existing folder")
	require.Len(t, p.Folders(), 256)

	require.NoError(t, p.RemoveFolder("f1"))
	require.NoError(t, p.AddFolder("over"))
	require.NoError(t, p.AddFolder("over2"))
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(p.AddFolder("over3")))
}
