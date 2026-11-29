// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

const userNodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:user</Uri></NamespaceUris>
  <UAVariable NodeId="ns=1;i=1" BrowseName="1:Open" DataType="i=6" AccessLevel="3" WriteMask="32">
    <DisplayName>Open</DisplayName>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=2" BrowseName="1:Closed" DataType="i=6" UserAccessLevel="3" UserWriteMask="32">
    <DisplayName>Closed</DisplayName>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3" BrowseName="ApplicationsExclude" DataType="i=1" AccessLevel="3" UserAccessLevel="3">
    <DisplayName>ApplicationsExclude</DisplayName>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=4" BrowseName="EndpointsExclude" DataType="i=1" AccessLevel="3">
    <DisplayName>EndpointsExclude</DisplayName>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=5" BrowseName="1:EndpointsExclude" DataType="i=1" AccessLevel="3">
    <DisplayName>EndpointsExclude</DisplayName>
  </UAVariable>
  <UAObject NodeId="ns=1;i=6" BrowseName="1:Object" WriteMask="64" UserWriteMask="1">
    <DisplayName>Object</DisplayName>
  </UAObject>
  <UAMethod NodeId="ns=1;i=7" BrowseName="1:Method" UserExecutable="false">
    <DisplayName>Method</DisplayName>
  </UAMethod>
</UANodeSet>`

// TestImportNodeSet_UserAttributesNotUsed: the UserAccessLevel, UserWriteMask
// and UserExecutable of a NodeSet are "Not used. Kept in schema for backward
// compatibility" (Part 6 Annex F, Tables F.2, F.8 and F.9).
func TestImportNodeSet_UserAttributesNotUsed(t *testing.T) {
	srv := newTestServer()
	require.NoError(t, srv.ImportNodeSetXML([]byte(userNodeSet)))
	ns, err := srv.Namespace(1)
	require.NoError(t, err)
	attr := func(i uint32, a ua.AttributeID) any {
		dv := ns.Attribute(ua.NewNumericNodeID(1, i), a)
		require.NotNil(t, dv)
		require.NotNil(t, dv.Value, "i=%d %v", i, a)
		return dv.Value.Value()
	}
	for _, x := range []struct {
		i              uint32
		access, user   byte
		write          ua.StatusCode
		mask, userMask uint32
	}{
		{1, 3, 3, ua.StatusOK, 32, 32},
		{2, 1, 1, ua.StatusBadNotWritable, 0, 0},
		{3, 3, 1, ua.StatusBadUserAccessDenied, 0, 0},
		{4, 3, 1, ua.StatusBadUserAccessDenied, 0, 0},
		{5, 3, 3, ua.StatusOK, 0, 0},
	} {
		require.Equal(t, x.access, attr(x.i, ua.AttributeIDAccessLevel), x.i)
		require.Equal(t, x.user, attr(x.i, ua.AttributeIDUserAccessLevel), x.i)
		require.Equal(t, x.mask, attr(x.i, ua.AttributeIDWriteMask), x.i)
		require.Equal(t, x.userMask, attr(x.i, ua.AttributeIDUserWriteMask), x.i)
		require.Equal(t, x.write, srv.Node(ua.NewNumericNodeID(1, x.i)).AccessStatus(ua.AccessLevelTypeCurrentWrite), x.i)
	}
	require.Equal(t, uint32(64), attr(6, ua.AttributeIDUserWriteMask))
	require.Equal(t, true, attr(7, ua.AttributeIDUserExecutable))
}
