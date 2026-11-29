// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// usersOf returns the UserNames of the modifications of n.
func usersOf(t *testing.T, h ModifiedHistoryReader, n *ua.NodeID) (users []string) {
	t.Helper()
	res, err := h.ReadModified(n, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), 0, nil)
	require.NoError(t, err)
	for _, m := range res.HistoryData.Value.(*ua.HistoryModifiedData).ModificationInfos {
		users = append(users, m.UserName)
	}
	return users
}

// userUpdates makes one update of each kind with a HistoryUpdate of a session
// whose user is user, empty for an anonymous one.
func userUpdates(t *testing.T, h HistoryProvider, n *ua.NodeID, base time.Time, user string) {
	t.Helper()
	srv := newTestServer()
	srv.SetHistorian(h)
	svc := &AttributeService{srv: srv}
	sess := srv.sb.NewSession()
	if user != "" {
		sess.identityToken = &ua.UserNameIdentityToken{UserName: user}
	}
	resp, err := svc.HistoryUpdate(context.Background(), nil, &ua.HistoryUpdateRequest{
		RequestHeader: &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
		HistoryUpdateDetails: []*ua.ExtensionObject{
			ua.NewExtensionObject(&ua.UpdateDataDetails{NodeID: n, PerformInsertReplace: ua.PerformUpdateTypeInsert, UpdateValues: []*ua.DataValue{updValue(base, 0.5, 1)}}),
			ua.NewExtensionObject(&ua.UpdateDataDetails{NodeID: n, PerformInsertReplace: ua.PerformUpdateTypeReplace, UpdateValues: []*ua.DataValue{updValue(base, 1, 1)}}),
			ua.NewExtensionObject(&ua.DeleteRawModifiedDetails{NodeID: n, StartTime: base.Add(2 * time.Second), EndTime: base.Add(2 * time.Second)}),
			ua.NewExtensionObject(&ua.DeleteAtTimeDetails{NodeID: n, ReqTimes: []time.Time{base.Add(3 * time.Second)}}),
		},
	}, 1)
	require.NoError(t, err)
	for _, r := range resp.(*ua.HistoryUpdateResponse).Results {
		require.Equal(t, ua.StatusOK, r.StatusCode)
	}
}

// TestHistoryUpdate_UserName: the userName of a ModificationInfo is "the name
// of the user that made the modification" (Part 11 §6.6.3), the ClientUserId of
// the session; null for an anonymous one and for a modification the
// application made.
//
// Regression: it was never set.
func TestHistoryUpdate_UserName(t *testing.T) {
	h, n, base := updHistory(10, 5)
	userUpdates(t, h, n, base, "alice")
	require.Equal(t, []string{"alice", "alice", "alice"}, usersOf(t, h, n))

	h, n, base = updHistory(10, 5)
	userUpdates(t, h, n, base, "")
	require.Equal(t, []string{"", "", ""}, usersOf(t, h, n))
	h.UpdateData(n, ua.PerformUpdateTypeUpdate, []*ua.DataValue{updValue(base, 4, 1)})
	h.DeleteRawModified(n, false, base.Add(4*time.Second), base.Add(4*time.Second))
	require.Equal(t, []string{"", "", "", "", ""}, usersOf(t, h, n))
	require.Equal(t, ua.StatusGoodEntryReplaced, h.ForUser("bob").(HistoryDataUpdater).UpdateData(n, ua.PerformUpdateTypeUpdate,
		[]*ua.DataValue{updValue(base, 0, 1)}).OperationResults[0])
	require.Equal(t, "bob", usersOf(t, h, n)[0])
}

// embeddingHistory has a method of its own for updates.
type embeddingHistory struct {
	*Historian
	updates int
}

func (h *embeddingHistory) UpdateData(nodeID *ua.NodeID, perform ua.PerformUpdateType, values []*ua.DataValue) *ua.HistoryUpdateResult {
	h.updates++
	return h.Historian.UpdateData(nodeID, perform, values)
}

// userHistory is a provider that takes the user of an update.
type userHistory struct {
	*Historian
	users []string
	none  bool
}

func (h *userHistory) HistoryForUser(userName string) HistoryProvider {
	h.users = append(h.users, userName)
	if h.none {
		return nil
	}
	return h.ForUser(userName)
}

// TestHistoryUpdate_UserHistoryProvider: the server makes an update with what
// HistoryForUser returns, and never goes past the methods of a provider that
// embeds a Historian.
func TestHistoryUpdate_UserHistoryProvider(t *testing.T) {
	h, n, base := updHistory(10, 5)
	own := &embeddingHistory{Historian: h}
	userUpdates(t, own, n, base, "alice")
	require.Equal(t, 2, own.updates)
	require.Equal(t, []string{"", "", ""}, usersOf(t, h, n))

	h, n, base = updHistory(10, 5)
	u := &userHistory{Historian: h}
	userUpdates(t, u, n, base, "alice")
	require.Equal(t, []string{"alice", "alice", "alice", "alice"}, u.users, "each of the details")
	require.Equal(t, []string{"alice", "alice", "alice"}, usersOf(t, h, n))

	h, n, base = updHistory(10, 5)
	userUpdates(t, &userHistory{Historian: h, none: true}, n, base, "alice")
	require.Equal(t, []string{"", "", ""}, usersOf(t, h, n))
}
