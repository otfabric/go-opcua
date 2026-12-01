// SPDX-License-Identifier: MIT

package keyservices_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/keyservices"
	"github.com/otfabric/go-opcua/internal/testutil/skscases"
	"github.com/otfabric/go-opcua/ua"
)

const sign = ua.MessageSecurityModeSign

// TestCheck: objects that name the same SKS, or none, share a SecurityGroup; those
// that name different ones conflict (OPC 10000-14 §6.2.5.4: the ApplicationUri is "the
// main key for the identification of the SKS").
func TestCheck(t *testing.T) {
	for _, tc := range skscases.Cases() {
		t.Run(tc.Name, func(t *testing.T) {
			wg := &ua.WriterGroupDataType{Name: "wg", SecurityMode: sign, SecurityGroupID: "g", SecurityKeyServices: tc.A}
			for name, conn := range map[string]*ua.PubSubConnectionDataType{
				"writer group": {Name: "b", WriterGroups: []*ua.WriterGroupDataType{{Name: "wg", SecurityMode: sign, SecurityGroupID: "g", SecurityKeyServices: tc.B}}},
				"reader group": {Name: "b", ReaderGroups: []*ua.ReaderGroupDataType{{Name: "rg", SecurityMode: sign, SecurityGroupID: "g", SecurityKeyServices: tc.B}}},
				"reader": {Name: "b", ReaderGroups: []*ua.ReaderGroupDataType{{Name: "rg",
					DataSetReaders: []*ua.DataSetReaderDataType{{Name: "r", SecurityMode: sign, SecurityGroupID: "g", SecurityKeyServices: tc.B}}}}},
				"reader of its group": {Name: "b", ReaderGroups: []*ua.ReaderGroupDataType{{Name: "rg", SecurityKeyServices: tc.B,
					DataSetReaders: []*ua.DataSetReaderDataType{{Name: "r", SecurityMode: sign, SecurityGroupID: "g"}}}}},
			} {
				cfg := &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{nil, {Name: "a", WriterGroups: []*ua.WriterGroupDataType{nil, wg}}, conn}}
				c := keyservices.Check(keyservices.Uses(cfg, tc.Defaults))
				require.Equal(t, tc.Shared, c == nil, name)
				if c == nil {
					continue
				}
				require.Equal(t, `connection "a": writer group "wg"`, c.First.Path(), name)
				require.Contains(t, c.Second.Path(), `connection "b": `, name)
				require.Contains(t, c.Error(), `the SecurityGroup "g"`, name)
				require.Contains(t, c.Error(), c.First.Path(), name)
				require.Contains(t, c.Error(), "another SecurityGroupId", name)
			}
		})
	}
}

// TestUses: only objects that secure messages with a SecurityGroup use it.
func TestUses(t *testing.T) {
	x, y := []*ua.EndpointDescription{skscases.Pull("urn:x")}, []*ua.EndpointDescription{skscases.Pull("urn:y")}
	require.Empty(t, keyservices.Uses(nil, nil))
	require.Empty(t, keyservices.Uses(&ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{nil, {
		WriterGroups: []*ua.WriterGroupDataType{nil, {SecurityMode: sign}, {SecurityGroupID: "g"}, {SecurityMode: ua.MessageSecurityModeNone, SecurityGroupID: "g"}},
		ReaderGroups: []*ua.ReaderGroupDataType{nil, {DataSetReaders: []*ua.DataSetReaderDataType{nil, {SecurityGroupID: "g", SecurityKeyServices: x}}}},
	}}}, x))
	uses := keyservices.Uses(&ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{{Name: "c",
		ReaderGroups: []*ua.ReaderGroupDataType{{Name: "rg", SecurityMode: sign, SecurityGroupID: "g", SecurityKeyServices: x, DataSetReaders: []*ua.DataSetReaderDataType{
			{Name: "own", SecurityMode: ua.MessageSecurityModeSignAndEncrypt, SecurityGroupID: "h", SecurityKeyServices: y},
			{Name: "inherits", SecurityMode: sign, SecurityGroupID: "h"},
		}}}}}}, y)
	require.Len(t, uses, 3)
	require.Equal(t, x, uses[0].Services)
	require.Equal(t, y, uses[1].Services)
	require.Equal(t, x, uses[2].Services)
	require.Equal(t, `connection "c": reader group "rg": reader "inherits"`, uses[2].Path())
	require.NotNil(t, keyservices.Check(uses))
	// Different SecurityGroups have nothing to do with one another.
	require.Nil(t, keyservices.Check(uses[:2]))
	// An EndpointUrl names an SKS that has no DiscoveryUrls (a tolerance).
	ep := skscases.Pull("")
	require.Empty(t, keyservices.Identity([]*ua.EndpointDescription{ep, {}}))
	ep.EndpointURL = "opc.tcp://x:4840"
	require.Len(t, keyservices.Identity([]*ua.EndpointDescription{ep, ep}), 1)
}
