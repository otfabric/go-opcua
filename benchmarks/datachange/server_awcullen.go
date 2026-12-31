// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"time"

	"github.com/awcullen/opcua/server"
	awua "github.com/awcullen/opcua/ua"
)

// serveAwcullen starts the server of github.com/awcullen/opcua and returns
// what sets a variable.
func serveAwcullen(l load, port int) (func(i int, value any, now time.Time), error) {
	url := "opc.tcp://localhost:" + strconv.Itoa(port)
	srv, err := server.New(
		awua.ApplicationDescription{
			ApplicationURI:  serverURI,
			ApplicationName: awua.LocalizedText{Text: "benchmarks"},
			ApplicationType: awua.ApplicationTypeServer,
			DiscoveryURLs:   []string{url},
		},
		filepath.Join(l.dir, "server.crt"), filepath.Join(l.dir, "server.key"), url,
		server.WithAnonymousIdentity(),
		server.WithSecurityPolicyURIs(awua.SecurityPolicyURINone, awua.SecurityPolicyURIBasic256Sha256),
		server.WithInsecureSkipVerify(), // both ends are this program
	)
	if err != nil {
		return nil, err
	}
	nm := srv.NamespaceManager()
	for nm.Len() < 2 {
		nm.Add("urn:otfabric:benchmarks:unused")
	}
	if ns := nm.Add("urn:otfabric:benchmarks"); ns != 2 {
		return nil, fmt.Errorf("the variables are in namespace %d", ns)
	}
	types := map[int]awua.NodeID{perObject - 1: awua.DataTypeIDString, perObject - 2: awua.DataTypeIDInt32}
	nodes := make([]*server.VariableNode, l.objects*perObject)
	all := make([]server.Node, len(nodes))
	for i := range nodes {
		dataType, ok := types[i%perObject]
		if !ok {
			dataType = awua.DataTypeIDDouble
		}
		name := variableName(i)
		nodes[i] = server.NewVariableNode(srv, awua.ParseNodeID(nodeID(l, i).String()),
			awua.QualifiedName{NamespaceIndex: 2, Name: name}, awua.LocalizedText{Text: name}, awua.LocalizedText{}, nil,
			[]awua.Reference{
				{ReferenceTypeID: awua.ReferenceTypeIDHasTypeDefinition, TargetID: awua.ExpandedNodeID{NodeID: awua.VariableTypeIDBaseDataVariableType}},
				{ReferenceTypeID: awua.ReferenceTypeIDOrganizes, IsInverse: true, TargetID: awua.ExpandedNodeID{NodeID: awua.ObjectIDObjectsFolder}},
			},
			awua.NewDataValue(valueAt(i, 0), 0, time.Now(), 0, time.Now(), 0), dataType, awua.ValueRankScalar, nil,
			awua.AccessLevelsCurrentRead, 0, false, nil)
		all[i] = nodes[i]
	}
	if err := nm.AddNodes(all...); err != nil {
		return nil, err
	}
	go func() { log.Println("awcullen:", srv.ListenAndServe()) }()
	time.Sleep(500 * time.Millisecond) // it does not tell when it listens
	return func(i int, value any, now time.Time) {
		nodes[i].SetValue(awua.NewDataValue(value, 0, now, 0, time.Now(), 0))
	}, nil
}
