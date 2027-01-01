// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"context"
	"log"
	"path/filepath"
	"time"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// serveGoOPCUA starts the server of this library and returns what sets a
// variable.
func serveGoOPCUA(l load, port int) (func(i int, value any, now time.Time), error) {
	n := l.objects * perObject
	limits := server.OperationalLimits{MaxMonitoredItemsPerCall: itemsPerCall, MaxNodesPerRead: itemsPerCall}
	opts := []server.Option{
		server.EndPoint("localhost", port),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithOperationLimits(limits),
		server.WithMaxMonitoredItemsPerSubscription(n),
		server.WithMaxMonitoredItemsPerSession(n),
		server.WithMaxMonitoredItems(n * l.clients),
		server.WithMaxMonitoredItemsPerSource(n * l.clients), // they come from one address
	}
	if l.secure {
		cert, key, err := readKeyPair(filepath.Join(l.dir, "server"))
		if err != nil {
			return nil, err
		}
		opts = append(opts,
			server.Certificate(cert.Raw), server.PrivateKey(key),
			server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
			server.WithInsecureAcceptUntrustedClientCertificates(), // both ends are this program
		)
	} else {
		opts = append(opts, server.InsecureNoSecurity())
	}
	srv, err := server.New(opts...)
	if err != nil {
		return nil, err
	}
	// Namespace 1 is that of the server itself.
	for len(srv.Namespaces()) < 2 {
		server.NewNodeNameSpace(srv, "urn:otfabric:benchmarks:unused")
	}
	ns := server.NewNodeNameSpace(srv, "urn:otfabric:benchmarks")
	if ns.ID() != 2 {
		log.Fatalf("the variables are in namespace %d", ns.ID())
	}
	nodes := make([]*server.Node, n)
	for i := range nodes {
		nodes[i] = ns.AddNode(server.NewVariableNode(nodeID(l, i), variableName(i), valueAt(i, 0)))
		ns.Objects().AddRef(nodes[i], server.RefType(35), true) // Organizes
	}
	if err := srv.Start(context.Background()); err != nil {
		return nil, err
	}
	return func(i int, value any, now time.Time) {
		node := nodes[i]
		err := node.SetAttribute(ua.AttributeIDValue, &ua.DataValue{
			EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:           ua.MustVariant(value),
			SourceTimestamp: now,
		})
		if err != nil {
			log.Fatal(err)
		}
		srv.ChangeNotification(node.ID())
	}, nil
}
