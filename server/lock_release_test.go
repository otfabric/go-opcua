// SPDX-License-Identifier: MIT

package server

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// The tests of this file cover application code that panics or ends its
// goroutine (runtime.Goexit) while the server holds a lock of its own: the
// lock is released, what the server keeps is consistent, and the next call
// succeeds.

// callReturns runs f on a goroutine of its own and reports whether f
// returned; a panic of f is recovered. A lock that f left held blocks the
// calls after it: t fails when f does not end in time.
func callReturns(t *testing.T, f func()) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		returned := false
		defer func() {
			_ = recover()
			done <- returned
		}()
		f()
		returned = true
	}()
	select {
	case r := <-done:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the call blocked: a lock was left held")
		return false
	}
}

// failOnce returns a function that fails as how the first time it is called
// after arm, and does nothing otherwise.
type failOnce struct {
	how atomic.Pointer[exitHow]
}

func (f *failOnce) arm(how exitHow) { f.how.Store(&how) }

func (f *failOnce) call() {
	if how := f.how.Swap(nil); how != nil {
		how.fail()
	}
}

// exitingEvents keeps the events of the Server Object, and fails once as
// armed when it is asked to record one.
type exitingEvents struct {
	*Historian
	failOnce
}

func (h *exitingEvents) RecordEvent(notifier *ua.NodeID, ev *HistoricalEvent) {
	h.call()
	h.Historian.RecordEvent(notifier, ev)
}

// eventHistoryOf makes h the history provider of s, with the events of the
// notifiers kept.
func eventHistoryOf(t *testing.T, s *Server, notifiers ...*ua.NodeID) *exitingEvents {
	t.Helper()
	h := &exitingEvents{Historian: NewHistorian()}
	s.SetHistorian(h)
	for _, n := range append([]*ua.NodeID{ua.NewNumericNodeID(0, id.Server)}, notifiers...) {
		h.EnableEvents(n, 1000)
		require.NoError(t, s.EnableEventHistory(n, EventHistoryOptions{}))
	}
	return h
}

// exitingAggregates is a history provider whose AggregateFunctions fail.
type exitingAggregates struct {
	*Historian
	how exitHow
}

func (h exitingAggregates) AggregateFunctions() []*ua.NodeID {
	h.how.fail()
	return nil
}

// organized returns the targets of the Organizes references of the
// AggregateFunctions folder.
func organized(s *Server) []string {
	var out []string
	for _, r := range s.Node(ua.NewNumericNodeID(0, aggregateFunctionsFolder)).refsSnapshot() {
		if r.IsForward && r.ReferenceTypeID.IntID() == id.Organizes {
			out = append(out, r.NodeID.NodeID.String())
		}
	}
	return out
}

// TestSetHistorianAggregateFunctionsFail: an AggregateFunctions that panics or
// ends the goroutine leaves the history provider and the AggregateFunctions
// folder as they were, and no lock held.
func TestSetHistorianAggregateFunctionsFail(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s := newTestServer()
			old := NewHistorian()
			s.SetHistorian(old)
			folder := organized(s)
			require.NotEmpty(t, folder)

			require.False(t, callReturns(t, func() { s.SetHistorian(exitingAggregates{NewHistorian(), how}) }))
			h, cps := s.history()
			require.Same(t, old, h)
			require.Same(t, cps, s.historyCPsNow.Load())
			require.Equal(t, folder, organized(s))

			// The next provider is set: histMu and histSetMu are free.
			next := NewHistorian()
			require.True(t, callReturns(t, func() { s.SetHistorian(next) }))
			h, _ = s.history()
			require.Same(t, next, h)
			require.True(t, callReturns(t, func() { s.SetHistorian(nil) }))
			require.Empty(t, organized(s))
		})
	}
}

// TestSetHistorianEventFails: an event history that panics or ends its
// goroutine while the AggregateFunctions folder changes loses that event only
// (recordEvent): the new provider is set, no lock is held, and the next call
// completes the folder.
func TestSetHistorianEventFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s := newTestServer()
			h := eventHistoryOf(t, s)
			folder := organized(s)
			s.ns0().(*NodeNameSpace).AddNodeVersion(s.Node(ua.NewNumericNodeID(0, aggregateFunctionsFolder)))
			h.arm(how)
			require.True(t, callReturns(t, func() { s.SetHistorian(exitingAggregatesNone{h}) }))
			require.Eventually(t, func() bool { return h.how.Load() == nil }, 30*time.Second, time.Millisecond, "the event history failed on the event")
			got, _ := s.history()
			require.Same(t, h, got.(exitingAggregatesNone).exitingEvents)
			require.True(t, callReturns(t, func() { s.SetHistorian(h) }))
			require.ElementsMatch(t, folder, organized(s))
		})
	}
}

// exitingAggregatesNone is the provider h without Aggregates.
type exitingAggregatesNone struct{ *exitingEvents }

func (exitingAggregatesNone) AggregateFunctions() []*ua.NodeID { return nil }

// TestAddConditionFirstEventFails: an event history that panics or ends its
// goroutine on the first event of a condition loses that event only: the
// condition is added and usable.
func TestAddConditionFirstEventFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s, _, src := alarmTestServer(t)
			h := eventHistoryOf(t, s, src.ID())
			h.arm(how)
			require.True(t, callReturns(t, func() { _, _ = s.AddCondition(ConditionConfig{Name: "A", Source: src.ID()}) }))
			require.Eventually(t, func() bool { return h.how.Load() == nil }, 30*time.Second, time.Millisecond, "the event history failed on the event")
			conds := s.Conditions()
			require.Len(t, conds, 1)
			c := conds[0]
			require.Equal(t, "A", c.Name())

			sev := uint16(700)
			var err error
			require.True(t, callReturns(t, func() { err = c.Update(ConditionUpdate{Severity: &sev}) }))
			require.NoError(t, err)
			require.Equal(t, sev, c.State().Severity)
			require.True(t, callReturns(t, func() { err = s.RemoveCondition(c.NodeID()) }))
			require.NoError(t, err)
		})
	}
}

// TestNodeVersionValueFails: a NodeVersion Property whose value function is
// the application's is the application's (design §6.5): the server never
// calls it to change the version, so a function that would panic or end the
// goroutine cannot fail a change of the node, and the change is still
// reported.
func TestNodeVersionValueFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s := newTestServer()
			ns, obj := addTestNamespace(s)
			p := ns.AddNodeVersion(obj)
			var f failOnce
			p.SetValueFunc(func() *ua.DataValue {
				f.call()
				return DataValueFromValue("7")
			})
			rec := recordChanges(t, s)
			a := ns.AddNewVariableStringNode("a", int32(1))
			f.arm(how)
			require.True(t, callReturns(t, func() { obj.AddRef(a, id.HasComponent, true) }))
			require.True(t, hasForwardRef(obj, a.ID(), id.HasComponent), "the reference was added")
			require.NotNil(t, f.how.Load(), "the application's value function was not called")
			require.True(t, p.appValue(), "the application's value function was not replaced")
			evs := rec.take(t)
			require.Len(t, evs, 1)
			require.Equal(t, ua.ModelChangeStructureVerbMaskReferenceAdded, verbsOf(evs[0].changes)[obj.ID().String()])
		})
	}
}

// TestConfigurationVersionValueFails: a ConfigurationVersion Property whose
// value function is the application's is the application's: the server never
// calls it to advance the version, so a function that would panic or end the
// goroutine cannot fail a change of a Constant Variable.
func TestConfigurationVersionValueFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			srv := newTestServer()
			ns, obj := addTestNamespace(srv)
			con := NewVariableNode(ua.NewStringNodeID(ns.ID(), "constant"), "constant", int32(1))
			require.NoError(t, con.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
			ns.AddNode(con)
			obj.AddRef(con, id.HasComponent, true)
			srv.startNamespaceMetadata()
			prop := srv.namespaceMetadataNode(ns.Name()).property("ConfigurationVersion")
			var f failOnce
			prop.SetValueFunc(func() *ua.DataValue {
				f.call()
				return DataValueFromValue(uint32(7))
			})

			f.arm(how)
			require.True(t, callReturns(t, func() { _ = con.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))) }))
			require.NotNil(t, f.how.Load(), "the application's value function was not called")
			require.True(t, prop.appValue(), "the application's value function was not replaced")
		})
	}
}

// TestMirrorEventFails: an event history that panics or ends its goroutine
// while the mirror of a reader is made loses that event only: no lock is held,
// and the next DataSet completes the mirror with the nodes made before: none
// twice.
func TestMirrorEventFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			s := pubsubModelServer(t, pubsub.NewConfiguration(nil,
				pubsub.AttachReaderGroups(pubsub.UDPConnection("conn", "opc.udp://239.0.0.1:4840", uint16(4)),
					pubsub.ReaderGroup("rg", pubsub.SetMirror(pubsub.DataSetReader("r", uint16(4), 2, 3, nil), "M")))))
			rid := s.componentsByPath()[componentPathKey(pubsub.KindDataSetReader, []string{"conn", "rg", "r"})].id
			s.ps.mu.Lock()
			c := s.ps.model.comps[rid]
			sds := c.sds
			s.ps.mu.Unlock()
			h := eventHistoryOf(t, s)
			s.ps.model.ns.AddNodeVersion(sds)
			mw := &pubsub.MirrorWrite{Reader: rid, Mirror: &ua.SubscribedDataSetMirrorDataType{ParentNodeName: "M"}, Changed: []int{0},
				Fields: []pubsub.ReceivedField{{Name: "x", Value: DataValueFromValue(int32(1))}}}

			h.arm(how)
			require.True(t, callReturns(t, func() { _ = s.writeMirror(mw) }))
			require.Eventually(t, func() bool { return h.how.Load() == nil }, 30*time.Second, time.Millisecond, "the event history failed on the event")
			var err error
			require.True(t, callReturns(t, func() { err = s.writeMirror(mw) }))
			require.NoError(t, err)
			mirrors := 0
			for _, r := range sds.refsSnapshot() {
				if r.IsForward && r.BrowseName.Name == "M" {
					mirrors++
				}
			}
			require.Equal(t, 1, mirrors)
			s.ps.mu.Lock()
			defer s.ps.mu.Unlock()
			require.NotNil(t, c.mirror)
			require.Len(t, c.mvars, 1)
			require.Equal(t, int32(1), c.mvars["x"].Value().Value.Value())
		})
	}
}

// TestSKSGroupMoveEventFails: an event history that panics or ends its
// goroutine while the node of a SecurityGroup moves to another folder loses
// that event only: no lock is held, the node is in its new folder, and the
// next move completes.
func TestSKSGroupMoveEventFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			h, _ := newPushModel(t)
			ev := eventHistoryOf(t, h.srv)
			cfg := pubsubsec.SecurityGroupConfig{SecurityGroupID: "sg", SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR, KeyLifetime: time.Hour,
				SecurityGroupFolder: []string{"a"}}
			require.NoError(t, h.ks.AddSecurityGroup(cfg))
			g := h.groups["sg"]
			require.NotNil(t, g)
			h.ns.AddNodeVersion(g)
			move := func(folder string) {
				c := cfg
				c.SecurityGroupFolder = []string{folder}
				_, _ = h.ks.UpdateConfiguration(nil, pubsubsec.ConfigurationUpdate{ModifyGroups: []pubsubsec.SecurityGroupConfig{c}})
			}
			folderOf := func(name string) *Node {
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.folderLocked([]string{name})
			}

			ev.arm(how)
			require.True(t, callReturns(t, func() { move("b") }))
			require.Eventually(t, func() bool { return ev.how.Load() == nil }, 30*time.Second, time.Millisecond, "the event history failed on the event")
			require.True(t, hasForwardRef(folderOf("b"), g.ID(), id.HasComponent))
			require.True(t, callReturns(t, func() { move("c") }))
			for name, in := range map[string]bool{"a": false, "b": false, "c": true} {
				require.Equal(t, in, hasForwardRef(folderOf(name), g.ID(), id.HasComponent), name)
			}
		})
	}
}

// TestSKSPushTargetEventFails: an event history that panics or ends its
// goroutine while the node of a push target is added loses that event only:
// no lock is held, and the next change completes the node: one node, in its
// folder.
func TestSKSPushTargetEventFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			h, p := newPushModel(t)
			ev := eventHistoryOf(t, h.srv)
			h.ns.AddNodeVersion(h.push.root)
			tgt := pubsubsec.PushTarget{ApplicationURI: "urn:a", EndpointURL: "opc.tcp://h", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
				RequestedKeyCount: 3, RetryInterval: time.Hour}

			ev.arm(how)
			require.True(t, callReturns(t, func() { _ = p.AddPushTarget(tgt) }))
			require.Eventually(t, func() bool { return ev.how.Load() == nil }, 30*time.Second, time.Millisecond, "the event history failed on the event")
			other := tgt
			other.ApplicationURI = "urn:b"
			var err error
			require.True(t, callReturns(t, func() { err = p.AddPushTarget(other) }))
			require.NoError(t, err)
			h.mu.Lock()
			defer h.mu.Unlock()
			for _, uri := range []string{"urn:a", "urn:b"} {
				n := h.push.targets[uri]
				require.NotNil(t, n, uri)
				require.True(t, hasForwardRef(h.push.root, n.node.ID(), id.HasComponent), uri)
			}
			targets := 0
			for _, r := range h.push.root.refsSnapshot() {
				if r.IsForward && r.ReferenceTypeID.IntID() == id.HasComponent && r.BrowseName.Name == "urn:a" {
					targets++
				}
			}
			require.Equal(t, 1, targets)
		})
	}
}

// TestSKSPushTargetRemoveEventFails: an event history that panics or ends its
// goroutine while the node of a removed push target is deleted loses that
// event only: no lock is held, and the next sync completes the deletion.
func TestSKSPushTargetRemoveEventFails(t *testing.T) {
	for _, how := range bothFailures {
		t.Run(string(how), func(t *testing.T) {
			h, p := newPushModel(t)
			ev := eventHistoryOf(t, h.srv)
			tgt := pubsubsec.PushTarget{ApplicationURI: "urn:a", EndpointURL: "opc.tcp://h", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
				RequestedKeyCount: 3, RetryInterval: time.Hour}
			require.NoError(t, p.AddPushTarget(tgt))
			require.NoError(t, p.AddFolder("f"))
			h.mu.Lock()
			node := h.push.targets["urn:a"].node
			h.mu.Unlock()
			h.ns.AddNodeVersion(h.push.root)

			ev.arm(how)
			require.True(t, callReturns(t, func() { _ = p.RemovePushTarget("urn:a") }))
			require.Eventually(t, func() bool { return ev.how.Load() == nil }, 30*time.Second, time.Millisecond, "the event history failed on the event")
			require.True(t, callReturns(t, func() { _ = p.RemoveFolder("f") }))
			h.mu.Lock()
			defer h.mu.Unlock()
			require.Nil(t, h.push.targets["urn:a"])
			require.Nil(t, h.srv.Node(node.ID()))
			require.Nil(t, h.pushFolderLocked([]string{"f"}))
		})
	}
}
