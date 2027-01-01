// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// dataChangeLoad is a server with the data items of subs subscriptions on each
// of vars Variables of its own.
type dataChangeLoad struct {
	srv   *Server
	svc   *MonitoredItemService
	nodes []*Node
	subs  []*Subscription
	tick  float64
}

func newDataChangeLoad(tb testing.TB, vars, subs int, interval time.Duration) *dataChangeLoad {
	tb.Helper()
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "load")
	l := &dataChangeLoad{srv: srv, svc: srv.MonitoredItemService}
	for i := range vars {
		l.nodes = append(l.nodes, ns.AddNewVariableStringNode("Object_"+strconv.Itoa(i/28)+"/Variable_"+strconv.Itoa(i%28), float64(0)))
	}
	// The server announces the changes of the namespace meanwhile.
	l.svc.Mu.Lock()
	defer l.svc.Mu.Unlock()
	for i := range subs {
		sub := NewSubscription()
		sub.srv, sub.ID, sub.Session = srv.SubscriptionService, uint32(i+1), srv.sb.NewSession()
		sub.serving.Store(true)
		l.subs = append(l.subs, sub)
		for _, n := range l.nodes {
			item := &MonitoredItem{
				ID: l.svc.NextID(), Sub: sub, Mode: ua.MonitoringModeReporting, queueSize: 1, discardOldest: true,
				timestampsToReturn: ua.TimestampsToReturnBoth, samplingInterval: interval,
				Req: &ua.MonitoredItemCreateRequest{
					ItemToMonitor:       &ua.ReadValueID{NodeID: n.ID(), AttributeID: ua.AttributeIDValue},
					RequestedParameters: &ua.MonitoringParameters{},
				},
			}
			key := n.ID().String()
			l.svc.Items[item.ID] = item
			l.svc.Nodes[key] = append(l.svc.Nodes[key], item)
			l.svc.Subs[sub.ID] = append(l.svc.Subs[sub.ID], item)
		}
	}
	return l
}

// change gives every Variable a new value and announces it.
func (l *dataChangeLoad) change(tb testing.TB) {
	l.tick++
	now := time.Now()
	for _, n := range l.nodes {
		if err := n.SetAttribute(ua.AttributeIDValue, &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(l.tick), SourceTimestamp: now,
		}); err != nil {
			tb.Fatal(err)
		}
		l.srv.ChangeNotification(n.ID())
	}
}

// sample has the sampler take the samples that were postponed, all of them.
func (l *dataChangeLoad) sample() {
	l.svc.Mu.Lock()
	now := time.Now()
	for _, sub := range l.subs {
		for _, item := range l.svc.Subs[sub.ID] {
			if l.svc.due.has(item) {
				l.svc.due.move(item, now)
			}
		}
	}
	l.svc.Mu.Unlock()
	l.svc.runSampler()
	for l.svc.samplerRuns.Load() != 0 { // the timer of a long run started another
		time.Sleep(time.Microsecond)
	}
}

// drain takes what a Publish response of each subscription has.
func (l *dataChangeLoad) drain(tb testing.TB) {
	for _, sub := range l.subs {
		out, from, _ := l.svc.drainReadable(sub.ID, 0, messageLimits{})
		if len(out) != len(l.nodes) {
			tb.Fatalf("%d notifications for %d changes", len(out), len(l.nodes))
		}
		sentValues(out, from)
	}
}

// BenchmarkDataChange is a change of all Variables of a server, from
// SetAttribute to the notifications of a Publish response. exception: the items
// have the sampling interval 0; sampler: the samples are postponed and taken by
// the sampler; unmonitored: no item monitors the Variables.
func BenchmarkDataChange(b *testing.B) {
	for _, vars := range []int{1, 1000, 15000} {
		b.Run(fmt.Sprintf("exception/%d", vars), func(b *testing.B) {
			l := newDataChangeLoad(b, vars, 1, 0)
			b.ReportAllocs()
			for b.Loop() {
				l.change(b)
				l.drain(b)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*vars), "ns/change")
		})
		b.Run(fmt.Sprintf("sampler/%d", vars), func(b *testing.B) {
			l := newDataChangeLoad(b, vars, 1, time.Hour)
			l.change(b)
			l.drain(b)
			b.ReportAllocs()
			for b.Loop() {
				l.change(b)
				l.sample()
				l.drain(b)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*vars), "ns/change")
		})
		b.Run(fmt.Sprintf("unmonitored/%d", vars), func(b *testing.B) {
			l := newDataChangeLoad(b, vars, 0, 0)
			b.ReportAllocs()
			for b.Loop() {
				l.change(b)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*vars), "ns/change")
		})
	}
}
