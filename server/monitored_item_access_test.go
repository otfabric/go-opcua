// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server/aggregate"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

func createItems(t *testing.T, svc *MonitoredItemService, hdr *ua.RequestHeader, subID uint32, items ...*ua.ReadValueID) []*ua.MonitoredItemCreateResult {
	t.Helper()
	reqs := make([]*ua.MonitoredItemCreateRequest, len(items))
	for i, rv := range items {
		reqs[i] = &ua.MonitoredItemCreateRequest{
			ItemToMonitor:       rv,
			MonitoringMode:      ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: uint32(i), SamplingInterval: 100, QueueSize: 1},
		}
	}
	resp, err := svc.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
		RequestHeader:      hdr,
		SubscriptionID:     subID,
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToCreate:      reqs,
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CreateMonitoredItemsResponse).Results
}

// TestCreateMonitoredItems_DeniedByAccessController: an item the user may not
// read is created and reports the status in the Publish response, without its
// value being read (Part 4 §5.13.2.1).
func TestCreateMonitoredItems_DeniedByAccessController(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	srv := svc.SubService.srv
	secret := ua.NewStringNodeID(svc.Items[itemID].Req.ItemToMonitor.NodeID.Namespace(), "secret")
	ns, err := srv.Namespace(int(secret.Namespace()))
	require.NoError(t, err)
	ns.(*NodeNameSpace).AddNode(NewVariableNode(secret, "secret", func() *ua.DataValue {
		t.Error("the value is read")
		return DataValueFromValue(int32(1))
	}))
	srv.cfg.accessController = historyDenier{node: secret}

	res := createItems(t, svc, hdr, sub.ID,
		&ua.ReadValueID{NodeID: secret, AttributeID: ua.AttributeIDValue},
		&ua.ReadValueID{NodeID: ua.NewStringNodeID(secret.Namespace(), "rw_int32"), AttributeID: ua.AttributeIDValue},
		// Event items are not reads of the node: the controller is not asked.
		&ua.ReadValueID{NodeID: ua.NewNumericNodeID(0, id.Server), AttributeID: ua.AttributeIDEventNotifier},
		&ua.ReadValueID{NodeID: secret, AttributeID: ua.AttributeIDValue, IndexRange: "0:1"},
		&ua.ReadValueID{NodeID: ua.NewStringNodeID(secret.Namespace(), "nosuch"), AttributeID: ua.AttributeIDValue},
	)
	require.Equal(t, ua.StatusOK, res[0].StatusCode)
	require.Equal(t, ua.StatusOK, res[1].StatusCode)
	// Bad_EventFilterInvalid (no filter given): past the access checks.
	require.Equal(t, ua.StatusBadEventFilterInvalid, res[2].StatusCode)
	require.Equal(t, ua.StatusOK, res[3].StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, res[4].StatusCode)

	out, more := svc.DrainQueuedNotifications(sub.ID, 0)
	require.False(t, more)
	require.Len(t, out, 3)
	for _, n := range out {
		if n.ClientHandle == 1 {
			require.Equal(t, ua.StatusOK, n.Value.Status)
			require.NotNil(t, n.Value.Value)
			continue
		}
		require.Equal(t, ua.StatusBadUserAccessDenied, n.Value.Status)
		require.Nil(t, n.Value.Value)
	}
}

func TestDeniedInPublish(t *testing.T) {
	value := &ua.ReadValueID{AttributeID: ua.AttributeIDValue}
	event := &ua.ReadValueID{AttributeID: ua.AttributeIDEventNotifier}
	require.True(t, deniedInPublish(value, ua.StatusBadUserAccessDenied))
	require.True(t, deniedInPublish(value, ua.StatusBadNotReadable))
	require.False(t, deniedInPublish(value, ua.StatusBadSecurityModeInsufficient))
	require.False(t, deniedInPublish(value, ua.StatusBadNodeIDUnknown))
	require.False(t, deniedInPublish(value, ua.StatusOK))
	require.False(t, deniedInPublish(event, ua.StatusBadUserAccessDenied))
}

// accessSwitch is an AccessController whose Read answer is set, with the
// events a session may receive.
type accessSwitch struct {
	DefaultAccessController
	read   atomic.Uint32
	events atomic.Uint32
	panics atomic.Bool
}

func (a *accessSwitch) set(st ua.StatusCode) { a.read.Store(uint32(st)) }

func (a *accessSwitch) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	if a.panics.Load() {
		panic("boom")
	}
	return ua.StatusCode(a.read.Load())
}

func (a *accessSwitch) CheckReceiveEvents(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	if a.panics.Load() {
		panic("boom")
	}
	return ua.StatusCode(a.events.Load())
}

// accessFixture is a samplerFixture with an accessSwitch.
func accessFixture(t *testing.T) (*samplerFixture, *accessSwitch) {
	t.Helper()
	f := newSamplerFixture(t)
	ac := &accessSwitch{}
	f.srv.cfg.accessController = ac
	f.sub.Session = f.srv.sb.NewSession()
	return f, ac
}

// drain returns the values of the notifications a Publish response takes, the
// status for one without a value.
func (f *samplerFixture) drain() []any {
	var got []any
	out, _ := f.svc.DrainQueuedNotifications(f.sub.ID, 0)
	for _, n := range out {
		if n.Value.Value != nil {
			got = append(got, n.Value.Value.Value())
		} else {
			got = append(got, n.Value.Status)
		}
	}
	return got
}

// TestMonitoredItemAccess_Changed: an item whose access rights go reports the
// status once, nothing that was read before, and values again when the rights
// are back (Part 4 §5.13.2.1).
func TestMonitoredItemAccess_Changed(t *testing.T) {
	f, ac := accessFixture(t)
	node := f.node("rw_int32")
	item := f.add(1, node, nil)
	other := f.add(2, f.node("rw_float64"), nil)

	f.set(node, int32(1))
	f.svc.ChangeNotification(f.node("rw_float64"))
	require.Len(t, f.drain(), 2)
	f.set(node, int32(2))
	f.set(node, int32(3))
	require.Len(t, f.queued(item), 2)

	// The values read before are not sent.
	ac.set(ua.StatusBadUserAccessDenied)
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())
	require.Empty(t, f.queued(item))
	// Nor is the last one sent repeated (ResendData).
	require.True(t, f.svc.resend(f.sub.ID))
	require.Equal(t, []any{ua.StatusBadUserAccessDenied, ua.StatusBadUserAccessDenied}, f.drain(), "item and other")
	require.Equal(t, ua.StatusBadUserAccessDenied, other.denied)

	// The status is reported once.
	f.set(node, int32(4))
	require.Empty(t, f.queued(item))

	ac.set(ua.StatusOK)
	f.set(node, int32(5))
	require.Equal(t, []any{int32(5)}, f.drain())

	// A sample that is refused takes the values queued before with it.
	f.set(node, int32(6))
	ac.set(ua.StatusBadNotReadable)
	f.set(node, int32(7))
	require.Equal(t, []any{ua.StatusBadNotReadable}, f.drain())

	// An AccessController that panics denies.
	ac.set(ua.StatusOK)
	f.set(node, int32(8))
	ac.panics.Store(true)
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())
}

// TestMonitoredItemAccess_OverlappingSample: the value of a sample that was
// begun with access rights and ends without is not sent.
func TestMonitoredItemAccess_OverlappingSample(t *testing.T) {
	f, ac := accessFixture(t)
	node := f.node("slow")
	reading, proceed := make(chan struct{}), make(chan struct{})
	f.ns.AddNode(NewVariableNode(node, "slow", func() *ua.DataValue {
		reading <- struct{}{}
		<-proceed
		return DataValueFromValue(int32(1))
	}))
	item := f.add(1, node, nil)
	done := make(chan struct{})
	go func() { defer close(done); f.svc.ChangeNotification(node) }()
	<-reading
	ac.set(ua.StatusBadUserAccessDenied)

	// The change is seen while the value is read: the item is sampled again.
	f.svc.reevaluate(ofSession(f.sub.Session))
	f.svc.Mu.Lock()
	require.True(t, item.resample)
	f.svc.Mu.Unlock()
	close(proceed)
	<-done
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())
	require.Eventually(t, func() bool {
		f.svc.Mu.Lock()
		defer f.svc.Mu.Unlock()
		return item.sampleSeq == 2 && item.reading == 0
	}, 5*time.Second, time.Millisecond)
}

// TestMonitoredItemAccess_Reevaluate: a change of the access rights is
// reported without a change of the value; items whose rights are the same,
// disabled items and those of other sessions are not sampled.
func TestMonitoredItemAccess_Reevaluate(t *testing.T) {
	f, ac := accessFixture(t)
	node := f.node("rw_int32")
	item := f.add(1, node, nil)
	off := f.add(2, node, func(mi *MonitoredItem) { mi.Mode = ua.MonitoringModeDisabled })
	f.set(node, int32(1))
	require.Equal(t, []any{int32(1)}, f.drain())
	seq := func(mi *MonitoredItem) uint64 {
		f.svc.Mu.Lock()
		defer f.svc.Mu.Unlock()
		return mi.sampleSeq
	}

	f.svc.reevaluate(ofSession(f.sub.Session))
	require.Equal(t, uint64(1), seq(item))

	ac.set(ua.StatusBadUserAccessDenied)
	f.svc.reevaluate(ofSession(f.srv.sb.NewSession()))
	require.Equal(t, uint64(1), seq(item), "another session")
	f.svc.reevaluate(ofSession(f.sub.Session))
	require.Eventually(t, func() bool { return len(f.queued(item)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())

	ac.set(ua.StatusOK)
	f.svc.reevaluate(ofSession(f.sub.Session))
	require.Eventually(t, func() bool { return len(f.queued(item)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []any{int32(1)}, f.drain())
	require.Zero(t, seq(off))

	(&Server{}).reevaluateItems(ofSession(nil)) // not started: nothing to do
}

// TestMonitoredItemAccess_SessionRoles: an item whose value depends on the
// roles of the session is sampled again, and what was read for other roles is
// not sent.
func TestMonitoredItemAccess_SessionRoles(t *testing.T) {
	f, _ := accessFixture(t)
	nid := newRolePermissionsNode(t, f.srv)
	f.sub.Session.setRoles([]*ua.NodeID{ua.RoleAuthenticatedUser.NodeID()})
	item := f.add(1, nid, func(mi *MonitoredItem) {
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDUserRolePermissions
	})
	f.svc.ChangeNotification(nid)
	require.Len(t, f.queued(item), 1)

	f.sub.Session.setRoles([]*ua.NodeID{ua.RoleOperator.NodeID()})
	f.svc.reevaluate(ofSession(f.sub.Session))
	require.Eventually(t, func() bool {
		f.svc.Mu.Lock()
		defer f.svc.Mu.Unlock()
		return item.sampleSeq == 2 && item.reading == 0
	}, 5*time.Second, time.Millisecond)
	out, _ := f.svc.DrainQueuedNotifications(f.sub.ID, 0)
	require.Len(t, out, 1)
	for _, rp := range rolePermissionsOf(t, out[0].Value) {
		require.True(t, rp.RoleID.Equal(ua.RoleOperator.NodeID()))
	}
}

// TestMonitoredItemAccess_Aggregate: an item with an AggregateFilter reports
// the status, calculates nothing while it may not be read, and calculates
// from what it read since when it may again.
func TestMonitoredItemAccess_Aggregate(t *testing.T) {
	f, ac := accessFixture(t)
	node := f.node("rw_int32")
	start := time.Now()
	item := f.add(1, node, func(mi *MonitoredItem) {
		mi.timestampsToReturn = ua.TimestampsToReturnBoth
		mi.agg = &aggregateItem{fn: ua.NewNumericNodeID(0, id.AggregateFunctionMaximum), cfg: aggregate.DefaultConfig(), pi: time.Second, piMS: 1000, start: start, next: start}
	})
	f.svc.aggItems.Add(1)
	f.set(node, int32(100))
	require.Len(t, item.agg.raw, 1)

	ac.set(ua.StatusBadUserAccessDenied)
	f.set(node, int32(1))
	require.Empty(t, item.agg.raw)
	f.svc.calculateAggregates(f.sub.ID, start.Add(10*time.Second))
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())

	ac.set(ua.StatusOK)
	f.set(node, int32(2))
	require.Len(t, item.agg.raw, 1)
	f.svc.calculateAggregates(f.sub.ID, start.Add(10*time.Second))
	require.NotContains(t, f.drain(), int32(100))
}

// TestMonitoredItemAccess_AccessLevel: the AccessLevel and the
// AccessRestrictions of the node count, and setting them is seen.
func TestMonitoredItemAccess_AccessLevel(t *testing.T) {
	f, _ := accessFixture(t)
	node := f.node("rw_int32")
	item := f.add(1, node, nil)
	f.set(node, int32(1))
	n := f.srv.Node(node)

	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentWrite))))
	require.Equal(t, []any{nil}, f.queued(item), "the value is gone, the status is there")
	require.Equal(t, []any{ua.StatusBadNotReadable}, f.drain())
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite))))
	require.Equal(t, []any{int32(1)}, f.drain())

	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired))))
	require.Equal(t, []any{ua.StatusBadSecurityModeInsufficient}, f.drain())
	// The channel of the session counts.
	f.sub.Session.channel.Store(uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, SecurityMode: ua.MessageSecurityModeSign}))
	f.svc.ChangeNotification(node)
	require.Equal(t, []any{int32(1)}, f.drain())

	// Another Attribute, and a Variable of a namespace without Nodes.
	f.add(2, node, func(mi *MonitoredItem) { mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDBrowseName })
	require.Equal(t, ua.StatusOK, f.svc.itemAccess(f.svc.Items[2]))
	f.add(3, ua.NewStringNodeID(77, "nowhere"), nil)
	require.Equal(t, ua.StatusOK, f.svc.itemAccess(f.svc.Items[3]))

	// A node without a server.
	require.NoError(t, NewVariableNode(ua.NewStringNodeID(1, "loose"), "loose", int32(1)).
		SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(1))))
}

// TestSetNamespaceDefaults_MonitoredItems: the defaults of a namespace take
// and give the access rights of the items of its nodes.
func TestSetNamespaceDefaults_MonitoredItems(t *testing.T) {
	f, _ := accessFixture(t)
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	node := f.node("rw_int32")
	item := f.add(1, node, nil)
	f.set(node, int32(1))
	require.Equal(t, []any{int32(1)}, f.drain())

	require.NoError(t, f.srv.SetNamespaceDefaults(f.ns.Name(), NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeRead},
	}}))
	require.Eventually(t, func() bool { return len(f.queued(item)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())

	require.NoError(t, f.srv.SetNamespaceDefaults(f.ns.Name(), NamespaceDefaults{}))
	require.Eventually(t, func() bool { return len(f.queued(item)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []any{int32(1)}, f.drain())
}

// TestRepublish_AccessRights: a message with a value that the session may not
// read any more is not available to it; one that only has the status is.
func TestRepublish_AccessRights(t *testing.T) {
	f, ac := accessFixture(t)
	svc := f.srv.SubscriptionService
	svc.Subs[f.sub.ID] = f.sub
	node := f.node("rw_int32")
	f.add(1, node, nil)
	republish := func(seq uint32) ua.StatusCode {
		resp, err := svc.Republish(context.Background(), nil, &ua.RepublishRequest{
			RequestHeader:  &ua.RequestHeader{AuthenticationToken: f.sub.Session.AuthTokenID},
			SubscriptionID: f.sub.ID, RetransmitSequenceNumber: seq,
		}, 1)
		require.NoError(t, err)
		return resp.Header().ServiceResult
	}
	publish := func(seq uint32) {
		out, from, _ := f.svc.drainReadable(f.sub.ID, 0)
		require.Len(t, out, 1)
		f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: seq}, sentValues(out, from))
	}
	f.set(node, int32(1))
	publish(1)
	f.set(node, int32(2))
	publish(2)
	require.Equal(t, ua.StatusOK, republish(1))

	ac.set(ua.StatusBadUserAccessDenied)
	f.set(node, int32(3))
	publish(3)
	require.Equal(t, ua.StatusBadMessageNotAvailable, republish(1))
	require.Equal(t, ua.StatusOK, republish(3))

	// It is gone, rather than available to whoever comes next.
	ac.set(ua.StatusOK)
	require.Equal(t, ua.StatusBadMessageNotAvailable, republish(1))
	require.Equal(t, ua.StatusOK, republish(2))
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, svc.ackPublishAcknowledgements(f.sub.Session,
		[]*ua.SubscriptionAcknowledgement{{SubscriptionID: f.sub.ID, SequenceNumber: 2}}))
	require.Empty(t, f.sub.sentItems)
}

// TestUnsentMessage_AccessRights: a message whose connection was gone is not
// sent with the next Publish request when the session may not read its values
// any more.
func TestUnsentMessage_AccessRights(t *testing.T) {
	f, ac := accessFixture(t)
	sub := f.sub
	sub.Channel = scNone() // without a connection: nothing can be sent
	sub.RevisedPublishingInterval, sub.RevisedLifetimeCount, sub.RevisedMaxKeepAliveCount = 10, 10000, 10000
	sub.publishingEnabled, sub.running = true, true
	f.srv.SubscriptionService.Subs[sub.ID] = sub
	done := make(chan struct{})
	go func() { defer close(done); sub.run() }()
	cleanup.Register(t, func() {
		f.srv.SubscriptionService.DeleteSubscription(sub.ID)
		<-done
	})
	publish := func(id uint32) {
		sub.Session.PublishRequests <- PubReq{ID: id, Channel: sub.Channel, Req: &ua.PublishRequest{
			RequestHeader: &ua.RequestHeader{AuthenticationToken: sub.Session.AuthTokenID},
		}}
	}
	sent := func(seqs ...uint32) {
		t.Helper()
		require.Eventually(t, func() bool { return slices.Equal(seqs, sub.availableSequenceNumbers()) }, 5*time.Second, time.Millisecond)
	}
	node := f.node("rw_int32")
	f.add(1, node, nil)
	f.set(node, int32(1))
	publish(1)
	sent(1)
	publish(2) // sent again: it may be read
	require.Eventually(t, func() bool { return len(sub.Session.PublishRequests) == 0 }, 5*time.Second, time.Millisecond)
	sent(1)

	ac.set(ua.StatusBadUserAccessDenied)
	publish(3)
	require.Eventually(t, func() bool { return len(sub.availableSequenceNumbers()) == 0 }, 5*time.Second, time.Millisecond)
	f.set(node, int32(2))
	publish(4)
	sent(2) // the status
	require.NotNil(t, sub.resendable(2))
}

// TestTransferSubscriptions_AccessRights: the items of a transferred
// Subscription have the access rights of the session and channel it has now.
func TestTransferSubscriptions_AccessRights(t *testing.T) {
	f, _ := accessFixture(t)
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	require.NoError(t, f.srv.SetNamespaceDefaults(f.ns.Name(), NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeRead},
	}}))
	f.srv.SubscriptionService.Subs[f.sub.ID] = f.sub
	f.sub.Session.setRoles([]*ua.NodeID{ua.RoleOperator.NodeID()})
	node := f.node("rw_int32")
	item := f.add(1, node, nil)
	f.set(node, int32(1))
	require.Equal(t, []any{int32(1)}, f.drain())

	to := f.srv.sb.NewSession()
	asAlice(f.sub.Session)
	asAlice(to)
	resp, err := f.srv.SubscriptionService.TransferSubscriptions(context.Background(), scNone(), &ua.TransferSubscriptionsRequest{
		RequestHeader:   &ua.RequestHeader{AuthenticationToken: to.AuthTokenID},
		SubscriptionIDs: []uint32{f.sub.ID},
	}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, resp.(*ua.TransferSubscriptionsResponse).Results[0].StatusCode)
	require.Eventually(t, func() bool { return len(f.queued(item)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())
}

// TestAuditEvents_AccessRights: an audit event that was queued is not sent to
// a session that may not receive it any more.
func TestAuditEvents_AccessRights(t *testing.T) {
	f, ac := accessFixture(t)
	item := f.add(1, ua.NewNumericNodeID(0, id.Server), func(mi *MonitoredItem) {
		mi.isEvent = true
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
	})
	f.srv.eventItems.register(item.ID, &EventMonitoredItem{})
	audit := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType), audit: true}
	emit := func() {
		f.srv.deliverToItem(item, audit, false, false)
		f.srv.deliverToItem(item, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}, false, false)
	}
	emit()
	evs, sent, more := f.sub.takeEvents(0, true)
	require.Len(t, evs, 2)
	require.Len(t, sent, 1)
	require.False(t, more)
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 1}, sent)
	f.sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 2}, sent)
	require.NotNil(t, f.sub.resendable(1))

	emit()
	ac.events.Store(uint32(ua.StatusBadUserAccessDenied))
	evs, sent, _ = f.sub.takeEvents(0, true)
	require.Len(t, evs, 1)
	require.Empty(t, sent)
	require.Nil(t, f.sub.resendable(1))

	ac.events.Store(uint32(ua.StatusOK))
	ac.panics.Store(true)
	require.Nil(t, f.sub.resendable(2), "an AccessController that panics denies")
}

func TestCreateMonitoredItems_AccessRestrictions(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	srv := svc.SubService.srv
	nid := svc.Items[itemID].Req.ItemToMonitor.NodeID
	n := srv.Node(nid)
	require.NotNil(t, n)
	n.mu.Lock()
	n.attr[ua.AttributeIDAccessRestrictions] = DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired))
	n.mu.Unlock()
	res := createItems(t, svc, hdr, sub.ID, &ua.ReadValueID{NodeID: nid, AttributeID: ua.AttributeIDValue})
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, res[0].StatusCode)
}
