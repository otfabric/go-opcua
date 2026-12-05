// SPDX-License-Identifier: MIT

package security

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// limitGroup is a SecurityGroup with one key.
func limitGroup(id string) SecurityGroupConfig {
	return SecurityGroupConfig{SecurityGroupID: id, SecurityPolicyURI: PolicyURIAes128CTR, KeyLifetime: time.Hour}
}

// fillGroups adds n SecurityGroups g0 to g<n-1>.
func fillGroups(t *testing.T, ks *KeyService, n int) {
	t.Helper()
	for i := range n {
		require.NoError(t, ks.AddSecurityGroup(limitGroup(fmt.Sprintf("g%d", i))))
	}
}

// TestSecurityGroupCountBounded: a KeyService keeps 256 SecurityGroups by
// default. AddSecurityGroup of one more is Bad_ResourceUnavailable and adds
// nothing; the SecurityGroups there keep their keys and their operations;
// RemoveSecurityGroup frees a place.
func TestSecurityGroupCountBounded(t *testing.T) {
	ks := NewKeyService()
	fillGroups(t, ks, 256)

	err := ks.AddSecurityGroup(limitGroup("over"))
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(err), "%v", err)
	_, ok := ks.SecurityGroup("over")
	require.False(t, ok)
	require.Len(t, ks.SecurityGroups(), 256)

	keys, err := ks.GetSecurityKeys("g0", 0, 0)
	require.NoError(t, err)
	require.Len(t, keys.Keys, 1)
	require.NoError(t, ks.ForceKeyRotation("g0"))
	require.NoError(t, ks.InvalidateKeys("g1"))
	src, err := ks.KeySource("g255")
	require.NoError(t, err)
	_, err = src.CurrentKeys()
	require.NoError(t, err)
	// An id in use is that, also at the limit.
	require.Equal(t, ua.StatusBadNodeIDExists, StatusCode(ks.AddSecurityGroup(limitGroup("g2"))))

	require.NoError(t, ks.RemoveSecurityGroup("g0"))
	require.NoError(t, ks.AddSecurityGroup(limitGroup("over")))
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(ks.AddSecurityGroup(limitGroup("over2"))))
	_, err = ks.GetSecurityKeys("over", 0, 0)
	require.NoError(t, err)
}

// TestUpdateConfigurationGroupCountBounded: UpdateConfiguration, and
// CheckUpdate, refuse SecurityGroups above the limit before they make keys
// and change nothing; one that removes a SecurityGroup frees its place for
// one it adds.
func TestUpdateConfigurationGroupCountBounded(t *testing.T) {
	ks := NewKeyService()
	fillGroups(t, ks, 256)

	add := ConfigurationUpdate{AddGroups: []SecurityGroupConfig{limitGroup("x")}}
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(ks.CheckUpdate(nil, add)))
	_, err := ks.UpdateConfiguration(nil, add)
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(err), "%v", err)
	_, ok := ks.SecurityGroup("x")
	require.False(t, ok)

	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"g0"}, AddGroups: []SecurityGroupConfig{limitGroup("x")}})
	require.NoError(t, err)
	_, ok = ks.SecurityGroup("x")
	require.True(t, ok)
	require.Len(t, ks.SecurityGroups(), 256)
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{AddGroups: []SecurityGroupConfig{limitGroup("y"), limitGroup("z")},
		RemoveGroups: []string{"g1"}})
	require.Equal(t, ua.StatusBadResourceUnavailable, StatusCode(err), "%v", err)
	_, ok = ks.SecurityGroup("g1")
	require.True(t, ok, "nothing changed")
}
