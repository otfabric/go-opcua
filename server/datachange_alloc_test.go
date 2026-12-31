// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestDataChange_Allocations: what a change of a Variable allocates between
// SetAttribute and the Publish response. A Notification and its DataValue are
// one allocation, and nothing else is made for each of them.
func TestDataChange_Allocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	const vars, runs = 200, 20
	perChange := func(f func()) float64 { return testing.AllocsPerRun(runs, f) / vars }

	values := make([]*ua.DataValue, 0, 2)
	for _, v := range []float64{1, 2} {
		values = append(values, DataValueFromValue(v))
	}
	round := 0
	change := func(l *dataChangeLoad) {
		round++
		for _, n := range l.nodes {
			_ = n.SetAttribute(ua.AttributeIDValue, values[round%2])
			l.srv.ChangeNotification(n.ID())
		}
	}

	t.Run("unmonitored", func(t *testing.T) {
		l := newDataChangeLoad(t, vars, 0, 0)
		change(l)
		// The value function that SetAttribute gives the Node.
		require.LessOrEqual(t, perChange(func() { change(l) }), 1.0)
	})
	t.Run("exception", func(t *testing.T) {
		l := newDataChangeLoad(t, vars, 1, 0)
		change(l)
		l.drain(t)
		require.LessOrEqual(t, perChange(func() { change(l); l.drain(t) }), 2.1)
	})
	t.Run("sampler", func(t *testing.T) {
		l := newDataChangeLoad(t, vars, 1, time.Hour)
		change(l)
		l.drain(t)
		require.LessOrEqual(t, perChange(func() { change(l); l.sample(); l.drain(t) }), 2.1)
	})
	t.Run("unchanged", func(t *testing.T) {
		l := newDataChangeLoad(t, vars, 1, 0)
		change(l)
		l.drain(t)
		// The value is read, and is no Notification.
		require.LessOrEqual(t, perChange(func() {
			for _, n := range l.nodes {
				l.srv.ChangeNotification(n.ID())
			}
		}), 1.0)
	})
}

// TestItemAccess_Allocations: a kept decision is used without an allocation.
func TestItemAccess_Allocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	l := newDataChangeLoad(t, 1, 1, 0)
	item := l.svc.Subs[1][0]
	require.Equal(t, ua.StatusOK, l.svc.itemAccess(item, accessOnPublish))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = l.svc.itemAccess(item, accessOnPublish) }))
}
