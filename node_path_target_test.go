// SPDX-License-Identifier: MIT

package opcua

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestPathTarget: the target of a browse path is the first one, beside those in
// other Servers (OPC 10000-4 §5.9.4, Uncertain_ReferenceOutOfServer) the first
// one in the Server that was asked.
func TestPathTarget(t *testing.T) {
	target := func(n, server, remaining uint32) *ua.BrowsePathTarget {
		return &ua.BrowsePathTarget{
			TargetID:           ua.NewExpandedNodeID(ua.NewNumericNodeID(0, n), "", server),
			RemainingPathIndex: remaining,
		}
	}
	const all = math.MaxUint32
	for _, tt := range []struct {
		name    string
		st      ua.StatusCode
		targets []*ua.BrowsePathTarget
		want    uint32
		err     error
	}{
		{"first", ua.StatusGood, []*ua.BrowsePathTarget{target(1, 0, all), target(2, 0, all)}, 1, nil},
		{"none", ua.StatusGood, nil, 0, ua.StatusBadUnexpectedError},
		{"bad", ua.StatusBadNoMatch, []*ua.BrowsePathTarget{target(1, 0, all)}, 0, ua.StatusBadNoMatch},
		{"beside another server", ua.StatusUncertainReferenceOutOfServer,
			[]*ua.BrowsePathTarget{target(1, 2, all), target(2, 0, 1), target(3, 0, all)}, 3, nil},
		{"in another server", ua.StatusUncertainReferenceOutOfServer,
			[]*ua.BrowsePathTarget{target(1, 2, all)}, 0, ua.StatusUncertainReferenceOutOfServer},
		{"in another server, good", ua.StatusGood, []*ua.BrowsePathTarget{nil, {}, target(1, 2, all), target(2, 0, all)}, 2, nil},
		{"only in another server", ua.StatusGood, []*ua.BrowsePathTarget{target(1, 2, all)}, 0, ua.StatusBadNoMatch},
		{"of an unknown namespace", ua.StatusGood, []*ua.BrowsePathTarget{{TargetID: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "urn:gone", 0), RemainingPathIndex: all}}, 0, ua.StatusBadNoMatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, err := pathTarget(&ua.BrowsePathResult{StatusCode: tt.st, Targets: tt.targets})
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				require.Nil(t, n)
				return
			}
			require.NoError(t, err)
			require.Equal(t, ua.NewNumericNodeID(0, tt.want), n)
		})
	}
	_, err := pathTarget(nil)
	require.ErrorIs(t, err, ua.StatusBadUnexpectedError)
}
