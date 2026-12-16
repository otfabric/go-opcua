// SPDX-License-Identifier: MIT

package server

import (
	"runtime"
	"testing"
	"testing/synctest"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// remapDoc is a NodeSet2 document with the namespace table uris and two
// objects in its namespace 1, the second a component of the first, and a
// variable in its namespace 2 when it has two namespaces.
func remapDoc(uris ...string) []byte {
	table := ""
	for _, u := range uris {
		table += "<Uri>" + u + "</Uri>"
	}
	second := ""
	if len(uris) > 1 {
		second = `
  <UAVariable NodeId="ns=2;i=7001" BrowseName="2:Level" DataType="i=6" ParentNodeId="ns=1;i=7000">
    <DisplayName>Level</DisplayName>
    <References><Reference ReferenceType="HasComponent" IsForward="false">ns=1;i=7000</Reference></References>
  </UAVariable>`
	}
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris>` + table + `</NamespaceUris>
  <Aliases><Alias Alias="HasComponent">i=47</Alias></Aliases>
  <UAObject NodeId="ns=1;i=7000" BrowseName="1:Tank">
    <DisplayName>Tank</DisplayName>
    <References><Reference ReferenceType="HasComponent">ns=1;i=7002</Reference></References>
  </UAObject>
  <UAObject NodeId="ns=1;i=7002" BrowseName="Valve">
    <DisplayName>Valve</DisplayName>
  </UAObject>` + second + `
</UANodeSet>`)
}

func namespaceNames(srv *Server) []string {
	var out []string
	for _, ns := range srv.Namespaces() {
		out = append(out, ns.Name())
	}
	return out
}

// TestImportNodeSetXML_RemapsNamespaces: the namespace indexes of a NodeSet
// are those of its NamespaceUris (Part 6 §F.2); a server whose table
// differs gets the nodes in its own namespaces for the same URIs.
//
// Regression: the document's indexes were used as the server's, so the
// nodes landed in whatever namespace had that index on the server, and
// each import added its URIs again as new namespaces.
func TestImportNodeSetXML_RemapsNamespaces(t *testing.T) {
	srv := newTestServer()
	other := NewNodeNameSpace(srv, "urn:test:other") // index 1
	require.Equal(t, uint16(1), other.ID())

	require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:tanks")))
	require.Equal(t, []string{"http://opcfoundation.org/UA/", "urn:test:other", "urn:test:tanks"}, namespaceNames(srv))

	tank, valve := ua.NewNumericNodeID(2, 7000), ua.NewNumericNodeID(2, 7002)
	require.NotNil(t, srv.Node(tank))
	require.Nil(t, other.Node(ua.NewNumericNodeID(1, 7000)), "nothing lands in the namespace with the document's index")
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: 2, Name: "Tank"}, srv.Node(tank).BrowseName())
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: 0, Name: "Valve"}, srv.Node(valve).BrowseName(),
		"a BrowseName without a prefix is in namespace 0 (Part 6 §5.1.12)")
	require.True(t, hasRef(srv.Node(tank), valve, id.HasComponent, true))

	// The same document again reuses the namespace.
	require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:tanks")))
	require.Len(t, srv.Namespaces(), 3)
}

// TestImportNodeSetXML_RemapsReorderedNamespaces: a document that lists two
// namespaces of the server in the other order.
func TestImportNodeSetXML_RemapsReorderedNamespaces(t *testing.T) {
	srv := newTestServer()
	b := NewNodeNameSpace(srv, "urn:test:b") // 1
	a := NewNodeNameSpace(srv, "urn:test:a") // 2

	require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:a", "urn:test:b")))
	require.Len(t, srv.Namespaces(), 3)
	tank, level := ua.NewNumericNodeID(a.ID(), 7000), ua.NewNumericNodeID(b.ID(), 7001)
	require.NotNil(t, a.Node(tank))
	require.NotNil(t, b.Node(level))
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: b.ID(), Name: "Level"}, srv.Node(level).BrowseName())
	require.True(t, hasRef(srv.Node(tank), level, id.HasComponent, true), "the reference follows both ends")
}

// TestImportNodeSetXML_MatchingNamespaces: a document whose indexes are
// those of the server is imported as before, and a URI the server has is
// not added again.
func TestImportNodeSetXML_MatchingNamespaces(t *testing.T) {
	srv := newTestServer()
	NewNodeNameSpace(srv, "urn:test:a") // 1

	require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:a", "urn:test:new")))
	require.Equal(t, []string{"http://opcfoundation.org/UA/", "urn:test:a", "urn:test:new"}, namespaceNames(srv))
	require.NotNil(t, srv.Node(ua.NewNumericNodeID(1, 7000)))
	require.NotNil(t, srv.Node(ua.NewNumericNodeID(2, 7001)))
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: 0, Name: "Valve"}, srv.Node(ua.NewNumericNodeID(1, 7002)).BrowseName())

	// A document without NamespaceUris names the server's indexes.
	require.NoError(t, srv.ImportNodeSetXML([]byte(`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <UAObject NodeId="ns=2;i=7100" BrowseName="2:Plain"><DisplayName>Plain</DisplayName></UAObject>
</UANodeSet>`)))
	require.NotNil(t, srv.Node(ua.NewNumericNodeID(2, 7100)))
}

// TestImportNodeSetXML_DuplicateURI: a document that lists a URI twice has
// both of its indexes in the one namespace of the server.
func TestImportNodeSetXML_DuplicateURI(t *testing.T) {
	srv := newTestServer()
	require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:twice", "urn:test:twice")))
	require.Equal(t, []string{"http://opcfoundation.org/UA/", "urn:test:twice"}, namespaceNames(srv))
	tank, level := ua.NewNumericNodeID(1, 7000), ua.NewNumericNodeID(1, 7001)
	require.NotNil(t, srv.Node(tank))
	require.True(t, hasRef(srv.Node(tank), level, id.HasComponent, true))
}

// TestImportNodeSetXML_RemapErrors: an index outside the namespace table
// of a document that needs to be rewritten fails the import.
func TestImportNodeSetXML_RemapErrors(t *testing.T) {
	srv := newTestServer()
	NewNodeNameSpace(srv, "urn:test:other")
	err := srv.ImportNodeSetXML([]byte(`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:doc</Uri></NamespaceUris>
  <UAObject NodeId="ns=3;i=1" BrowseName="3:Bad"><DisplayName>Bad</DisplayName></UAObject>
</UANodeSet>`))
	require.ErrorContains(t, err, "map the namespaces of the NodeSet")
	require.ErrorContains(t, err, "not in the namespace table")
}

// TestNamespaceIndex_Full: a server without a free namespace index cannot
// take a new namespace.
func TestNamespaceIndex_Full(t *testing.T) {
	srv := newTestServer()
	fillNamespaces(srv, maxNamespaces)

	idx, err := srv.namespaceIndex("urn:test:filler")
	require.NoError(t, err)
	require.Equal(t, uint16(1), idx)
	_, err = srv.namespaceIndex("urn:test:new")
	require.ErrorContains(t, err, "no namespace index left")
	_, err = srv.addNamespaces([]string{"urn:test:filler", "urn:test:new"})
	require.ErrorContains(t, err, "no namespace index left")
}

// fillNamespaces gives srv n namespaces, the new ones the same NameSpace
// "urn:test:filler".
func fillNamespaces(srv *Server, n int) {
	filler := NewNameSpace("urn:test:filler")
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for len(srv.namespaces) < n {
		srv.namespaces = append(srv.namespaces, filler)
		srv.nsURIs = append(srv.nsURIs, filler.Name())
	}
	srv.publishNamespaces()
}

// observedNames is a NameSpace of an application that sees what an import asks
// for.
type observedNames struct {
	*NodeNameSpace
	names int
	name  func(call int) string
	added func(n *Node)
}

func (o *observedNames) Name() string {
	o.names++
	return o.name(o.names)
}

func (o *observedNames) AddNode(n *Node) *Node {
	if o.added != nil {
		o.added(n)
	}
	return o.NodeNameSpace.AddNode(n)
}

// TestImportNodeSetXML_NamespaceAddedMeanwhile: a namespace that the program
// adds while the namespaces of a document are looked up does not get its nodes.
func TestImportNodeSetXML_NamespaceAddedMeanwhile(t *testing.T) {
	srv := newTestServer()
	var meanwhile *NodeNameSpace
	o := &observedNames{NodeNameSpace: NewNameSpace(""), name: func(int) string { return "urn:test:observed" }}
	srv.AddNamespace(o)
	srv.namespacesPlanned = func() {
		if meanwhile == nil {
			meanwhile = NewNodeNameSpace(srv, "urn:test:meanwhile")
		}
	}
	require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:doc")))
	require.Equal(t, uint16(2), meanwhile.ID())
	require.Nil(t, srv.Node(ua.NewNumericNodeID(2, 7001)))
	require.NotNil(t, srv.Node(ua.NewNumericNodeID(3, 7001)))
	require.Equal(t, "urn:test:doc", srv.Namespaces()[3].Name())
	// The NameSpace of the application was asked for its name once, when it
	// was added: the import looks up the names the server keeps.
	require.Equal(t, 1, o.names)

	// A NameSpace whose name changes after it was added keeps the first.
	srv.AddNamespace(&observedNames{NodeNameSpace: NewNameSpace(""), name: func(call int) string {
		return map[bool]string{true: "urn:test:later", false: "urn:test:first"}[call > 1]
	}})
	idx, err := srv.namespaceIndex("urn:test:first")
	require.NoError(t, err)
	require.Equal(t, uint16(4), idx)
	require.Equal(t, "urn:test:first", srv.NamespaceURIs()[4])
}

// TestImportNodeSetXML_FullMeanwhile: the program takes the last index.
func TestImportNodeSetXML_FullMeanwhile(t *testing.T) {
	srv := newTestServer()
	srv.AddNamespace(&observedNames{NodeNameSpace: NewNameSpace(""), name: func(int) string { return "urn:test:observed" }})
	srv.namespacesPlanned = func() { fillNamespaces(srv, maxNamespaces) }
	require.ErrorContains(t, srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:doc")), "no namespace index left")
	require.Nil(t, srv.Node(ua.NewNumericNodeID(1, 7000)))
}

// TestImportNodeSetXML_DefaultsFirst: the nodes of a Model have its defaults
// when they are added.
func TestImportNodeSetXML_DefaultsFirst(t *testing.T) {
	srv := newTestServer()
	added := 0
	o := &observedNames{NodeNameSpace: NewNameSpace(""), name: func(int) string { return "urn:test:model" }}
	o.added = func(n *Node) {
		if d := srv.namespaceDefaults(n.ID().Namespace()); d != nil && len(d.RolePermissions) == 1 {
			added++
		}
	}
	srv.AddNamespace(o)
	require.NoError(t, srv.ImportNodeSetXML([]byte(modelNodeSet)))
	require.Equal(t, 2, added)
}

// TestImportNodeSetXML_OneAtATime: an import adds the nodes of a NameSpace of
// the application without the lock of the server; another import meanwhile
// waits for it, and an import that panics in the NameSpace lets the next one
// run.
func TestImportNodeSetXML_OneAtATime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := newTestServer()
		o := &observedNames{NodeNameSpace: NewNameSpace(""), name: func(int) string { return "urn:test:observed" }}
		srv.AddNamespace(o)
		second := make(chan error, 1)
		held, started := false, false
		o.added = func(*Node) {
			if !freeOf(&srv.mu) {
				held = true
			}
			if started {
				return
			}
			started = true
			go func() { second <- srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:second")) }()
			go func() { second <- srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:third")) }()
			synctest.Wait() // both imports wait for this one
			require.NotContains(t, srv.NamespaceURIs(), "urn:test:second")
			require.NotContains(t, srv.NamespaceURIs(), "urn:test:third")
		}
		second = make(chan error, 2)
		require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:first")))
		require.NoError(t, <-second)
		require.NoError(t, <-second)
		require.Contains(t, srv.NamespaceURIs(), "urn:test:second")
		require.Contains(t, srv.NamespaceURIs(), "urn:test:third")
		require.False(t, held, "the NameSpace was asked with the lock of the server")

		// A NameSpace of the application that panics or ends its goroutine
		// fails its call, on a goroutine of the server: the import goes on.
		o.added = func(*Node) { panic("added") }
		require.NotPanics(t, func() { _ = srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:panic")) })
		o.added = func(*Node) { runtime.Goexit() }
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			_ = srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:exit"))
		}()
		<-exited
		o.added = nil
		require.Error(t, srv.ImportNodeSetXML([]byte("<not a nodeset")))
		require.NoError(t, srv.ImportNodeSetXML(remapDoc("urn:test:observed", "urn:test:after")), "the panic, the exit and the error ended their imports")
		require.NoError(t, srv.Close())
	})
}
