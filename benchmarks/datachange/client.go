// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"sync/atomic"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
)

// itemsPerCall is how many monitored items a CreateMonitoredItems request has.
const itemsPerCall = 1000

// consume runs the clients. They are those of go-opcua for every server.
func consume(l load, url string) error {
	ctx := context.Background()
	counts := make([]atomic.Int64, l.clients)
	for i := range counts {
		c, err := connect(ctx, l, url)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close(ctx) }()
		if err := monitor(ctx, l, c, &counts[i]); err != nil {
			return err
		}
	}
	return answer("ready", func() []int64 {
		out := make([]int64, len(counts))
		for i := range counts {
			out[i] = counts[i].Load()
		}
		return out
	})
}

func connect(ctx context.Context, l load, url string) (*opcua.Client, error) {
	opts := []opcua.Option{opcua.InsecureNoSecurity()}
	if l.secure {
		endpoints, err := opcua.GetEndpoints(ctx, url)
		if err != nil {
			return nil, err
		}
		var ep *ua.EndpointDescription
		for _, e := range endpoints {
			if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 && e.SecurityMode == ua.MessageSecurityModeSignAndEncrypt {
				ep = e
			}
		}
		if ep == nil {
			return nil, fmt.Errorf("the server has no endpoint for Basic256Sha256 with SignAndEncrypt")
		}
		cert, key, err := readKeyPair(filepath.Join(l.dir, "client"))
		if err != nil {
			return nil, err
		}
		opts = []opcua.Option{
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
			opcua.Certificate(cert.Raw), opcua.PrivateKey(key), opcua.ApplicationURI(clientURI),
			opcua.InsecureSkipVerify(), // both ends are this program
		}
	}
	c, err := opcua.NewClient(url, opts...)
	if err != nil {
		return nil, err
	}
	return c, c.Connect(ctx)
}

// monitor subscribes to every variable and counts the data changes in count.
func monitor(ctx context.Context, l load, c *opcua.Client, count *atomic.Int64) error {
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{
		Interval:                   l.tick,
		MaxNotificationsPerPublish: uint32(l.objects*perObject) + 1,
	}, ch)
	if err != nil {
		return err
	}
	go func() {
		for n := range ch {
			if n.Error != nil {
				log.Println("client:", n.Error)
				continue
			}
			if dc, ok := n.Value.(*ua.DataChangeNotification); ok {
				count.Add(int64(len(dc.MonitoredItems)))
			}
		}
	}()
	var items []*ua.MonitoredItemCreateRequest
	for i := range l.objects * perObject {
		items = append(items, &ua.MonitoredItemCreateRequest{
			ItemToMonitor:  &ua.ReadValueID{NodeID: nodeID(l, i), AttributeID: ua.AttributeIDValue, DataEncoding: &ua.QualifiedName{}},
			MonitoringMode: ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{
				ClientHandle: uint32(i), SamplingInterval: float64(l.tick.Milliseconds()), QueueSize: 1, DiscardOldest: true,
			},
		})
	}
	for len(items) > 0 {
		n := min(len(items), itemsPerCall)
		res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, items[:n]...)
		if err != nil {
			return err
		}
		for _, r := range res.Results {
			if r.StatusCode != ua.StatusOK {
				return fmt.Errorf("a monitored item was refused: %w", r.StatusCode)
			}
		}
		items = items[n:]
	}
	return nil
}

// nodeID is the NodeId of the i-th variable, in the namespace 2.
func nodeID(l load, i int) *ua.NodeID {
	if l.numeric {
		return ua.NewNumericNodeID(2, uint32(10000+i))
	}
	return ua.NewStringNodeID(2, variableName(i))
}

// variableName is the name of the i-th variable.
func variableName(i int) string {
	return fmt.Sprintf("Plant.Object%03d.Variable%02d", i/perObject, i%perObject)
}
