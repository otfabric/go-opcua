// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// accessNodeSet returns a NodeSet of the namespace uri with the nodes.
func accessNodeSet(uri string, models string, nodes ...string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>` + uri + `</Uri><Uri>http://opcfoundation.org/UA/Vendor/</Uri></NamespaceUris>` + models + `
  <Aliases>
    <Alias Alias="Organizes">i=35</Alias><Alias Alias="HasModellingRule">i=37</Alias><Alias Alias="HasTypeDefinition">i=40</Alias>
    <Alias Alias="HasSubtype">i=45</Alias><Alias Alias="HasProperty">i=46</Alias><Alias Alias="HasComponent">i=47</Alias>
  </Aliases>` + strings.Join(nodes, "\n") + `</UANodeSet>`)
}

// accessVariable is a Variable with the attributes and References given.
func accessVariable(i int, name, attributes string, refs ...string) string {
	return fmt.Sprintf(`<UAVariable NodeId="ns=1;i=%d" BrowseName="%s" DataType="i=6" %s><DisplayName>v</DisplayName><References>%s</References></UAVariable>`,
		i, name, attributes, strings.Join(refs, ""))
}

func accessAttr(t *testing.T, srv *Server, i uint32, a ua.AttributeID) any {
	t.Helper()
	nid := ua.NewNumericNodeID(1, i)
	ns, err := srv.Namespace(1)
	require.NoError(t, err)
	dv := ns.Attribute(nid, a)
	require.NotNil(t, dv)
	require.NotNil(t, dv.Value, "i=%d %v", i, a)
	return dv.Value.Value()
}

// TestImportNodeSet_UserAccessLevel: a UserAccessLevel of a NodeSet, which is
// "Not used" (Part 6 §F.8), restricts the AccessLevel and grants nothing;
// without one the UserAccessLevel is the AccessLevel.
func TestImportNodeSet_UserAccessLevel(t *testing.T) {
	var nodes []string
	cases := []struct {
		attributes string
		user       byte
	}{
		{``, 1},
		{`AccessLevel="1"`, 1},
		{`AccessLevel="1" UserAccessLevel="3"`, 1},
		{`UserAccessLevel="3"`, 1},
		{`AccessLevel="3"`, 3},
		{`AccessLevel="3" UserAccessLevel="1"`, 1},
		{`AccessLevel="3" UserAccessLevel="3"`, 3},
		{`AccessLevel="3" UserAccessLevel="2"`, 2},
		{`AccessLevel="3" UserAccessLevel="0"`, 0},
		{`AccessLevel="3" UserAccessLevel=""`, 0},
		{`AccessLevel="3" UserAccessLevel="256"`, 1},
		{`AccessLevel="3" UserAccessLevel="4294967295"`, 1},
		{`AccessLevel="2"`, 2},
		{`AccessLevel="2" UserAccessLevel="256"`, 0},
		{`AccessLevel="0"`, 0},
		{`AccessLevel="15" UserAccessLevel="7"`, 7},
		{`AccessLevel="15"`, 15},
		{`AccessLevel="8195"`, 3},
		{`AccessLevel="2147483651"`, 1},
	}
	for i, c := range cases {
		nodes = append(nodes, accessVariable(i+1, "1:v", c.attributes))
	}
	srv := newTestServer()
	require.NoError(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:access", "", nodes...)))
	for i, c := range cases {
		n := uint32(i + 1)
		require.Equal(t, c.user, accessAttr(t, srv, n, ua.AttributeIDUserAccessLevel), c.attributes)
		level := accessAttr(t, srv, n, ua.AttributeIDAccessLevel).(byte)
		require.Zero(t, c.user&^level, c.attributes)
		want := ua.StatusOK
		switch {
		case level&2 == 0:
			want = ua.StatusBadNotWritable
		case c.user&2 == 0:
			want = ua.StatusBadUserAccessDenied
		}
		require.Equal(t, want, srv.Node(ua.NewNumericNodeID(1, n)).AccessStatus(ua.AccessLevelTypeCurrentWrite), c.attributes)
	}

	// What is no number fails the import, before anything is added.
	for _, bad := range []string{`AccessLevel="3" UserAccessLevel="-1"`, `UserAccessLevel="read"`, `UserWriteMask="4294967296"`} {
		srv := newTestServer()
		require.Error(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:bad", "", accessVariable(1, "1:v", bad))), bad)
		require.Len(t, srv.Namespaces(), len(newTestServer().Namespaces()))
	}
}

// TestImportNodeSet_UserWriteMask is the same for the UserWriteMask, whose
// default does not open the Attributes that decide about the access.
func TestImportNodeSet_UserWriteMask(t *testing.T) {
	display, all := uint32(ua.AttributeWriteMaskDisplayName), uint32(1<<26-1)
	var nodes []string
	cases := []struct {
		attributes string
		user       uint32
	}{
		{``, 0},
		{fmt.Sprintf(`WriteMask="%d"`, display), display},
		{fmt.Sprintf(`WriteMask="%d"`, all), all &^ accessWriteMask},
		{fmt.Sprintf(`WriteMask="%d" UserWriteMask="0"`, all), 0},
		{fmt.Sprintf(`WriteMask="%d" UserWriteMask="%d"`, all, all), all},
		{fmt.Sprintf(`WriteMask="%d" UserWriteMask="%d"`, display, all), display},
		{fmt.Sprintf(`UserWriteMask="%d"`, all), 0},
	}
	for i, c := range cases {
		nodes = append(nodes, accessVariable(i+1, "1:v", c.attributes))
	}
	nodes = append(nodes,
		`<UAObject NodeId="ns=1;i=20" BrowseName="1:o" WriteMask="64"><DisplayName>o</DisplayName></UAObject>`,
		`<UAObjectType NodeId="ns=1;i=21" BrowseName="1:t" WriteMask="64"><DisplayName>t</DisplayName></UAObjectType>`,
		`<UAObjectType NodeId="ns=1;i=22" BrowseName="1:t2" WriteMask="64" UserWriteMask="64"><DisplayName>t</DisplayName></UAObjectType>`,
		`<UADataType NodeId="ns=1;i=23" BrowseName="1:d" WriteMask="64"><DisplayName>d</DisplayName></UADataType>`,
		`<UAReferenceType NodeId="ns=1;i=24" BrowseName="1:r" WriteMask="64"><DisplayName>r</DisplayName></UAReferenceType>`,
		`<UAVariableType NodeId="ns=1;i=25" BrowseName="1:vt" WriteMask="64"><DisplayName>v</DisplayName></UAVariableType>`,
		`<UAMethod NodeId="ns=1;i=26" BrowseName="1:m" WriteMask="64"><DisplayName>m</DisplayName></UAMethod>`,
	)
	srv := newTestServer()
	require.NoError(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:access", "", nodes...)))
	for i, c := range cases {
		n := uint32(i + 1)
		require.Equal(t, c.user, accessAttr(t, srv, n, ua.AttributeIDUserWriteMask), c.attributes)
		mask := accessAttr(t, srv, n, ua.AttributeIDWriteMask).(uint32)
		require.Zero(t, c.user&^mask, c.attributes)
		ns, err := srv.Namespace(1)
		require.NoError(t, err)
		for attr, bit := range attributeWriteBits {
			st := checkAttributeWrite(ns, ua.NewNumericNodeID(1, n), attr, nil)
			denied := st == ua.StatusBadUserAccessDenied || st == ua.StatusBadNotWritable
			if attr != ua.AttributeIDNodeID && attr != ua.AttributeIDNodeClass {
				require.Equal(t, c.user&uint32(bit) == 0, denied, "%s %v %v", c.attributes, attr, st)
			}
		}
	}
	for i, want := range map[uint32]uint32{20: 64, 21: 0, 22: 64, 23: 0, 24: 0, 25: 0, 26: 64} {
		require.Equal(t, want, accessAttr(t, srv, i, ua.AttributeIDUserWriteMask), i)
	}
}

// TestImportNodeSet_Executable: the Executable of a UAMethod, which a
// UserExecutable restricts (Part 6 §F.9), is what Read tells and Call does.
func TestImportNodeSet_Executable(t *testing.T) {
	method := func(i int, attributes string) string {
		return fmt.Sprintf(`<UAMethod NodeId="ns=1;i=%d" BrowseName="1:m%d" %s><DisplayName>m</DisplayName><References><Reference ReferenceType="HasComponent" IsForward="false">ns=1;i=100</Reference></References></UAMethod>`, i, i, attributes)
	}
	cases := []struct {
		attributes       string
		executable, user bool
		call             ua.StatusCode
	}{
		{``, true, true, ua.StatusOK},
		{`UserExecutable="true"`, true, true, ua.StatusOK},
		{`UserExecutable="false"`, true, false, ua.StatusBadUserAccessDenied},
		{`Executable="false"`, false, false, ua.StatusBadNotExecutable},
		{`Executable="false" UserExecutable="true"`, false, false, ua.StatusBadNotExecutable},
	}
	nodes := []string{`<UAObject NodeId="ns=1;i=100" BrowseName="1:o"><DisplayName>o</DisplayName></UAObject>`}
	for i, c := range cases {
		nodes = append(nodes, method(i+1, c.attributes))
	}
	srv := newTestServer()
	require.NoError(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:access", "", nodes...)))
	require.Error(t, newTestServer().ImportNodeSetXML(accessNodeSet("urn:test:access", "", method(1, `UserExecutable="maybe"`))))
	obj := ua.NewNumericNodeID(1, 100)
	for i, c := range cases {
		n := uint32(i + 1)
		require.Equal(t, c.executable, accessAttr(t, srv, n, ua.AttributeIDExecutable), c.attributes)
		require.Equal(t, c.user, accessAttr(t, srv, n, ua.AttributeIDUserExecutable), c.attributes)
		m := ua.NewNumericNodeID(1, n)
		srv.RegisterMethod(obj, m, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
		resp, err := (&MethodService{srv: srv}).Call(context.Background(), nil, &ua.CallRequest{
			RequestHeader: reqHeader(), MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj, MethodID: m}}}, 1)
		require.NoError(t, err)
		require.Equal(t, c.call, resp.(*ua.CallResponse).Results[0].StatusCode, c.attributes)
	}
}

// protectedNodes are Variables with an AccessLevel of CurrentRead and
// CurrentWrite and no UserAccessLevel.
func protectedNodes() []string {
	const al = `AccessLevel="3" WriteMask="64"`
	ref := func(typ, target string) string {
		return `<Reference ReferenceType="` + typ + `" IsForward="false">` + target + `</Reference>`
	}
	return []string{
		`<UAObjectType NodeId="ns=1;i=100" BrowseName="1:T"><DisplayName>T</DisplayName><References>` + ref("HasSubtype", "i=58") + `<Reference ReferenceType="HasComponent">ns=1;i=12</Reference></References></UAObjectType>`,
		`<UAVariableType NodeId="ns=1;i=101" BrowseName="1:VT"><DisplayName>VT</DisplayName><References>` + ref("HasSubtype", "i=63") + `</References></UAVariableType>`,
		`<UAObject NodeId="ns=1;i=102" BrowseName="1:o"><DisplayName>o</DisplayName><References>` + ref("HasComponent", "ns=1;i=100") + `</References></UAObject>`,
		`<UAObject NodeId="ns=1;i=103" BrowseName="1:i"><DisplayName>i</DisplayName><References><Reference ReferenceType="HasTypeDefinition">ns=1;i=100</Reference>` + ref("Organizes", "i=85") + `</References></UAObject>`,
		// The application's own.
		accessVariable(1, "1:Own", al, ref("HasComponent", "ns=1;i=103"), `<Reference ReferenceType="HasTypeDefinition">ns=1;i=101</Reference>`),
		accessVariable(2, "1:Own2", al+` ParentNodeId="ns=1;i=103"`),
		// Two that organize each other.
		accessVariable(3, "1:Cycle", al, ref("Organizes", "ns=1;i=4")),
		accessVariable(4, "1:Cycle2", al, ref("Organizes", "ns=1;i=3")),
		// Of a type definition.
		accessVariable(10, "1:Child", al, ref("HasComponent", "ns=1;i=100"), `<Reference ReferenceType="HasModellingRule">i=78</Reference>`),
		accessVariable(11, "1:Grandchild", al, ref("HasProperty", "ns=1;i=102")),
		accessVariable(12, "1:Forward", al),
		accessVariable(13, "1:OfVariableType", al, ref("HasProperty", "ns=1;i=101")),
		accessVariable(14, "1:Parent", al+` ParentNodeId="ns=1;i=100"`),
		accessVariable(15, "1:BadParent", al+` ParentNodeId="x=1"`),
		accessVariable(16, "1:NoParent", al+` ParentNodeId="ns=1;i=999"`),
		accessVariable(17, "1:NoNode", al, ref("HasComponent", "ns=1;i=999")),
		// Of a model of the OPC Foundation, a Role among them.
		accessVariable(20, "2:Status", al, ref("HasComponent", "ns=1;i=103")),
		accessVariable(21, "ApplicationsExclude", al, ref("HasProperty", "ns=1;i=103")),
		// A SelectionListType.
		accessVariable(22, "1:Selection", al, `<Reference ReferenceType="HasTypeDefinition">i=16309</Reference>`),
		// With RolePermissions.
		strings.Replace(accessVariable(30, "1:Restricted", al), "</UAVariable>",
			`<RolePermissions><RolePermission Permissions="1">i=15644</RolePermission></RolePermissions></UAVariable>`, 1),
	}
}

// TestImportNodeSet_ProtectedNodes: Nodes that are not the application's own
// stay closed without a UserAccessLevel or UserWriteMask.
func TestImportNodeSet_ProtectedNodes(t *testing.T) {
	check := func(t *testing.T, srv *Server, i uint32, open bool) {
		t.Helper()
		user, mask := byte(1), uint32(0)
		if open {
			user, mask = 3, 64
		}
		require.Equal(t, user, accessAttr(t, srv, i, ua.AttributeIDUserAccessLevel), i)
		require.Equal(t, mask, accessAttr(t, srv, i, ua.AttributeIDUserWriteMask), i)
	}
	protected := []uint32{10, 11, 12, 13, 14, 15, 16, 17, 20, 21, 22}
	for name, controller := range map[string]func(*Server) AccessController{
		"default":  func(*Server) AccessController { return DefaultAccessController{} },
		"pointer":  func(*Server) AccessController { return &DefaultAccessController{} },
		"rbac":     func(s *Server) AccessController { return NewRBACAccessController(s) },
		"embedded": func(*Server) AccessController { return struct{ DefaultAccessController }{} },
		"own":      func(*Server) AccessController { return struct{ AccessController }{DefaultAccessController{}} },
	} {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer()
			srv.cfg.accessController = controller(srv)
			require.NoError(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:access", "", protectedNodes()...)))
			check(t, srv, 1, true)
			check(t, srv, 2, true)
			check(t, srv, 3, true)
			check(t, srv, 4, true)
			for _, i := range protected {
				check(t, srv, i, false)
			}
			// RolePermissions that the controller enforces, or that it alone
			// decides about.
			check(t, srv, 30, name == "rbac" || name == "own")

			// Another document that adds to the type.
			require.NoError(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:access", "",
				accessVariable(40, "1:Later", `AccessLevel="3"`, `<Reference ReferenceType="HasComponent" IsForward="false">ns=1;i=100</Reference>`))))
			check(t, srv, 40, false)
		})
	}

	t.Run("default permissions of the model", func(t *testing.T) {
		const models = `<Models><Model ModelUri="urn:test:access"><RolePermissions><RolePermission Permissions="1">i=15644</RolePermission></RolePermissions></Model></Models>`
		for _, rbac := range []bool{false, true} {
			srv := newTestServer()
			if rbac {
				srv.cfg.accessController = NewRBACAccessController(srv)
			}
			require.NoError(t, srv.ImportNodeSetXML(accessNodeSet("urn:test:access", models,
				accessVariable(1, "1:v", `AccessLevel="3" WriteMask="64"`),
				accessVariable(2, "1:v", `AccessLevel="3" WriteMask="64" HasNoPermissions="true"`))))
			check(t, srv, 1, rbac)
			check(t, srv, 2, true)
		}
	})

	t.Run("AddNodes", func(t *testing.T) {
		f := newAddNodesFixture(t)
		require.NoError(t, f.srv.ImportNodeSetXML(accessNodeSet("urn:test:types", "", protectedNodes()...)))
		ns, ok := f.srv.namespaceLookup("urn:test:types")
		require.True(t, ok)
		n, st := f.add(t, "instance", ua.NodeClassObject, nil, func(i *ua.AddNodesItem) {
			i.TypeDefinition = ua.NewExpandedNodeID(ua.NewNumericNodeID(ns, 100), "", 0)
		})
		require.Equal(t, ua.StatusOK, st)
		var child *Node
		for _, r := range n.allRefs() {
			if c := f.srv.Node(r.NodeID.NodeID); r.IsForward && standardID(r.ReferenceTypeID) == id.HasComponent {
				child = c
			}
		}
		require.NotNil(t, child)
		require.Equal(t, "Child", child.BrowseName().Name)
		require.Equal(t, ua.StatusBadUserAccessDenied, child.AccessStatus(ua.AccessLevelTypeCurrentWrite))
		require.EqualValues(t, 1, f.read(t, child, ua.AttributeIDUserAccessLevel))
		require.EqualValues(t, 0, f.read(t, child, ua.AttributeIDUserWriteMask))

		// The application opens it.
		require.NoError(t, child.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(3))))
		require.Equal(t, ua.StatusOK, child.AccessStatus(ua.AccessLevelTypeCurrentWrite))
	})
}
