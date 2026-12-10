// SPDX-License-Identifier: MIT

package subscription

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestMonitoredItem_Triggering verifies the triggering links of Part 4
// §5.13.1.6: an item in Sampling mode that another item triggers is reported
// when, and only when, its triggering item reports; a Reporting item reports by
// itself; deleting the triggering item or the link ends it.
func TestMonitoredItem_Triggering(t *testing.T) {
	c, f, _ := rawSetup(t)
	sub := newRawSub(t, c, rawSubParams{keepAlive: 1})

	onlyKeepAlives := func(msg string) {
		t.Helper()
		for i := 0; i < 3; i++ {
			p := publish(t, c)
			require.True(t, isKeepAlive(p), "%s: got %v", msg, values(dataOf(t, p)))
		}
	}

	ids := sub.mustCreateItems(ua.TimestampsToReturnNeither,
		itemSpec{node: f.Int32, handle: 1, queue: 5, discard: true},
		itemSpec{node: f.Double, handle: 2, queue: 5, discard: true, modeSet: true, mode: ua.MonitoringModeSampling},
	)
	trig, linked := ids[0], ids[1]
	require.Equal(t, []uint32{1}, handles(sub.nextData()), "the initial value of the Reporting item only")

	res := mustSendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
		SubscriptionID: sub.id, TriggeringItemID: trig, LinksToAdd: []uint32{linked},
	})
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.AddResults)

	// The sampled item changes: queued, not reported on its own.
	writeDouble(t, c, f.Double, 1.5)
	writeDouble(t, c, f.Double, 2.5)
	onlyKeepAlives("a triggered item in Sampling mode")

	// The triggering item reports: the triggered item's queue goes with it,
	// its initial value and both changes.
	writeInt32(t, c, f.Int32, 7)
	got := sub.nextData()
	require.Equal(t, []uint32{1, 2, 2, 2}, handles(got))
	v := values(got)
	require.Equal(t, int32(7), v[0])
	require.Equal(t, []any{1.5, 2.5}, v[2:], "the changes after the fixture's initial value")

	// Nothing queued: the next trigger reports itself alone.
	writeInt32(t, c, f.Int32, 8)
	require.Equal(t, []uint32{1}, handles(sub.nextData()))

	// The link removed: the sampled item stays silent when the trigger reports.
	res = mustSendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
		SubscriptionID: sub.id, TriggeringItemID: trig, LinksToRemove: []uint32{linked},
	})
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.RemoveResults)
	writeDouble(t, c, f.Double, 3.5)
	writeInt32(t, c, f.Int32, 9)
	require.Equal(t, []uint32{1}, handles(sub.nextData()))

	// Nothing to add or remove, an unknown subscription, and a trigger of
	// another one.
	_, err := sendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{SubscriptionID: sub.id, TriggeringItemID: trig})
	require.ErrorIs(t, err, ua.StatusBadNothingToDo)
	_, err = sendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
		SubscriptionID: sub.id + 1000, TriggeringItemID: trig, LinksToAdd: []uint32{linked},
	})
	require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)
	other := newRawSub(t, c, rawSubParams{})
	_, err = sendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
		SubscriptionID: other.id, TriggeringItemID: trig, LinksToAdd: []uint32{linked},
	})
	require.ErrorIs(t, err, ua.StatusBadMonitoredItemIDInvalid)
	mustSendRaw[ua.DeleteSubscriptionsResponse](t, c, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{other.id}})

	// Linked again, then the triggering item deleted: its links go with it.
	mustSendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
		SubscriptionID: sub.id, TriggeringItemID: trig, LinksToAdd: []uint32{linked},
	})
	mustSendRaw[ua.DeleteMonitoredItemsResponse](t, c, &ua.DeleteMonitoredItemsRequest{SubscriptionID: sub.id, MonitoredItemIDs: []uint32{trig}})
	writeDouble(t, c, f.Double, 4.5)
	onlyKeepAlives("a triggered item whose trigger is gone")
}

// TestMonitoredItem_TriggeringEnabledAfterLinks verifies the way a client gets
// the first samples of triggered items: it creates the triggering item
// Disabled, makes its links and then enables it. An enabled item reports its
// first sample as soon as possible (Part 4 §5.13.1.3), and that sample is the
// first notification queued for the triggering item after the creation of the
// link (§5.13.1.6): the items it triggers come with it. Enabled in Sampling
// mode, the triggering item triggers without being reported itself.
func TestMonitoredItem_TriggeringEnabledAfterLinks(t *testing.T) {
	c, f, _ := rawSetup(t)
	sub := newRawSub(t, c, rawSubParams{keepAlive: 1})
	writeInt32(t, c, f.Int32, 21)
	writeDouble(t, c, f.Double, 6.5)

	ids := sub.mustCreateItems(ua.TimestampsToReturnNeither,
		itemSpec{node: f.Int32, handle: 1, queue: 5, discard: true, modeSet: true, mode: ua.MonitoringModeDisabled},
		itemSpec{node: f.Double, handle: 2, queue: 5, discard: true, modeSet: true, mode: ua.MonitoringModeSampling},
	)
	trig, linked := ids[0], ids[1]
	res := mustSendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
		SubscriptionID: sub.id, TriggeringItemID: trig, LinksToAdd: []uint32{linked},
	})
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.AddResults)
	for range 3 {
		p := publish(t, c)
		require.True(t, isKeepAlive(p), "a Disabled triggering item does not trigger: got %v", values(dataOf(t, p)))
	}

	require.Equal(t, []ua.StatusCode{ua.StatusOK}, sub.setMode(ua.MonitoringModeReporting, trig))
	got := sub.nextData()
	require.Equal(t, []uint32{1, 2}, handles(got), "the first sample of the triggering item and of the item it triggers")
	require.Equal(t, []any{int32(21), 6.5}, values(got))

	// Enabled in Sampling mode, the triggering item reports the item it
	// triggers and not itself.
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, sub.setMode(ua.MonitoringModeDisabled, trig))
	writeDouble(t, c, f.Double, 7.5)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, sub.setMode(ua.MonitoringModeSampling, trig))
	got = sub.nextData()
	require.Equal(t, []uint32{2}, handles(got))
	require.Equal(t, []any{7.5}, values(got))
}

// TestMonitoredItem_TriggeringOfEvents verifies the triggering links of event
// items (Part 4 §5.13.1.6): an event item in Sampling mode reports what it
// queued when a data item triggers it, and a triggering event item in Sampling
// mode is not reported itself.
func TestMonitoredItem_TriggeringOfEvents(t *testing.T) {
	f, url := eventSetup(t)
	rig := newEventRig(t, f, url)
	sampling := func(handle uint32) itemSpec {
		return itemSpec{node: f.EventObject, attr: ua.AttributeIDEventNotifier, handle: handle, queue: 10, discard: true,
			modeSet: true, mode: ua.MonitoringModeSampling, filter: eventFilter([]string{"Severity"})}
	}
	ids := rig.sub.mustCreateItems(ua.TimestampsToReturnNeither,
		itemSpec{node: f.Int32, handle: 1, queue: 5, discard: true},
		sampling(2),
		itemSpec{node: f.Double, handle: 3, queue: 5, discard: true, modeSet: true, mode: ua.MonitoringModeSampling},
	)
	data, event, sampled := ids[0], ids[1], ids[2]
	require.Equal(t, []uint32{1}, handles(rig.sub.nextData()))
	link := func(from, to uint32) {
		t.Helper()
		res := mustSendRaw[ua.SetTriggeringResponse](t, rig.c, &ua.SetTriggeringRequest{
			SubscriptionID: rig.sub.id, TriggeringItemID: from, LinksToAdd: []uint32{to},
		})
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.AddResults)
	}

	// The data item triggers the event item.
	link(data, event)
	rig.emit(&server.BaseEvent{Severity: 10})
	rig.emit(&server.BaseEvent{Severity: 20})
	writeInt32(t, rig.c, f.Int32, 7)
	p := publish(t, rig.c)
	require.Equal(t, []uint32{1}, handles(dataOf(t, p)))
	var got []any
	for _, ev := range eventsOf(p) {
		require.Equal(t, uint32(2), ev.ClientHandle)
		got = append(got, ev.EventFields[0].Value())
	}
	require.Equal(t, []any{uint16(10), uint16(20)}, got)

	// The event item triggers a data item, and is not reported.
	link(event, sampled)
	rig.emit(&server.BaseEvent{Severity: 30})
	var triggered []dataChange
	eventually(t, func() bool {
		p := publish(t, rig.c)
		require.Empty(t, eventsOf(p))
		triggered = append(triggered, dataOf(t, p)...)
		return len(triggered) > 0
	}, "the triggered data item")
	require.Equal(t, []uint32{3}, handles(triggered))
}

// TestMonitoredItem_TriggeringLinkLimit verifies the bound of
// server.WithMaxTriggeringLinksPerSubscription: a SetTriggering request after
// which the subscription would have more links is refused as a whole with
// Bad_TooManyOperations (Part 4 §5.13.5.3, Table 73) and changes nothing;
// removing a link makes room for another.
func TestMonitoredItem_TriggeringLinkLimit(t *testing.T) {
	srv, url := newServer(t, server.WithMaxTriggeringLinksPerSubscription(2))
	f := testutil.AddFixture(t, srv)
	c := newClient(t, url)
	sub := newRawSub(t, c, rawSubParams{keepAlive: 1})
	ids := sub.mustCreateItems(ua.TimestampsToReturnNeither,
		itemSpec{node: f.Int32, handle: 1, queue: 1, discard: true},
		itemSpec{node: f.Double, handle: 2, queue: 1, discard: true},
		itemSpec{node: f.String, handle: 3, queue: 1, discard: true},
		itemSpec{node: f.Bool, handle: 4, queue: 1, discard: true},
	)
	set := func(add, remove []uint32) (*ua.SetTriggeringResponse, error) {
		return sendRaw[ua.SetTriggeringResponse](t, c, &ua.SetTriggeringRequest{
			SubscriptionID: sub.id, TriggeringItemID: ids[0], LinksToAdd: add, LinksToRemove: remove,
		})
	}

	res, err := set(ids[1:3], nil)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, res.AddResults)

	// A third link: refused.
	_, err = set(ids[3:4], nil)
	require.ErrorIs(t, err, ua.StatusBadTooManyOperations)

	// Replacing one link by another stays within the bound.
	res, err = set(ids[3:4], ids[1:2])
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.RemoveResults)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.AddResults)

	// The link removed above is gone: removing it again is an invalid id.
	res, err = set(nil, ids[1:2])
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusBadMonitoredItemIDInvalid}, res.RemoveResults)
}
