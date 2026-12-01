// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// pubsubAdmins gives every user the Role ConfigureAdmin, bob Operator too.
func pubsubAdmins() server.Option {
	return server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		roles := []*ua.NodeID{ua.RoleConfigureAdmin.NodeID()}
		if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "bob" {
			roles = append(roles, ua.RoleOperator.NodeID())
		}
		return roles
	})
}

// TestPubSubDefaultKeyServicesAccess: a client that replaces the
// DefaultSecurityKeyServices needs the rights to what the groups and
// DataSetReaders that use them publish and write (OPC 10000-14 §6.2.12.4).
func TestPubSubDefaultKeyServicesAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	own := topFile("urn:own").DefaultSecurityKeyServices
	writers := func(mode ua.MessageSecurityMode, services []*ua.EndpointDescription, dataSet string) func(*ua.PubSubConnectionDataType) {
		return func(c *ua.PubSubConnectionDataType) {
			g := pubsub.WriterGroup("wg", 1, time.Hour, pubsub.DataSetWriter("w", 1, dataSet))
			g.SecurityMode, g.SecurityKeyServices = mode, services
			if mode != ua.MessageSecurityModeNone {
				g.SecurityGroupID = "sg1"
			}
			c.WriterGroups = []*ua.WriterGroupDataType{g}
		}
	}
	readers := func(gmode ua.MessageSecurityMode, gservices []*ua.EndpointDescription, rmode ua.MessageSecurityMode, rservices []*ua.EndpointDescription) func(*ua.PubSubConnectionDataType) {
		return func(c *ua.PubSubConnectionDataType) {
			md := pubsub.DataSetMetaDataOf(pubsub.PublishedDataItems("d", pubsub.Var("v", ua.NewNumericNodeID(0, 1), ua.TypeIDInt32)))
			r := pubsub.SetTargetVariables(pubsub.DataSetReader("r", uint16(9), 1, 1, md), pubsub.Target(ua.NewStringNodeID(1, "target")))
			r.SecurityMode, r.SecurityKeyServices = rmode, rservices
			g := pubsub.ReaderGroup("rg", r)
			g.SecurityMode, g.SecurityKeyServices = gmode, gservices
			if gmode != ua.MessageSecurityModeNone {
				g.SecurityGroupID = "sg1"
			}
			if rmode == ua.MessageSecurityModeSign || rmode == ua.MessageSecurityModeSignAndEncrypt {
				r.SecurityGroupID = "sg1"
			}
			c.ReaderGroups = []*ua.ReaderGroupDataType{g}
		}
	}
	const none, sign, encrypt, inherit = ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt, ua.MessageSecurityModeInvalid
	for _, tc := range []struct {
		name   string
		conf   func(*ua.PubSubConnectionDataType)
		denied bool // for alice; bob may do all of it
	}{
		{"a WriterGroup", writers(encrypt, nil, "secret"), true},
		{"a signed WriterGroup", writers(sign, nil, "secret"), true},
		{"a WriterGroup of open data", writers(encrypt, nil, "open"), false},
		{"a WriterGroup without security", writers(none, nil, "secret"), false},
		{"a WriterGroup with SecurityKeyServices", writers(encrypt, own, "secret"), false},
		{"a ReaderGroup", readers(encrypt, nil, inherit, nil), true},
		{"a DataSetReader", readers(none, nil, encrypt, nil), true},
		{"a ReaderGroup with SecurityKeyServices", readers(encrypt, own, inherit, nil), false},
		{"a DataSetReader with SecurityKeyServices", readers(none, nil, encrypt, own), false},
		{"readers without security", readers(none, nil, inherit, nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newEnforcement(t, func(f *enforcement) {
				for _, name := range []string{"open", "secret", "target"} {
					n := f.ns.AddNewVariableStringNode(name, int32(1))
					if name != "open" {
						permit(t, n, ua.RoleOperator, ua.PermissionTypeRead|ua.PermissionTypeWrite)
					}
				}
				rt := f.srv.PubSub()
				for _, name := range []string{"open", "secret"} {
					_, err := rt.AddPublishedDataSet(pubsub.PublishedDataItems(name, pubsub.Var("v", ua.NewStringNodeID(f.ns.ID(), name), ua.TypeIDInt32)))
					require.NoError(t, err)
				}
				c := pubsub.UDPConnection("c", pubsubUDPURL(t), uint16(7))
				tc.conf(c)
				_, err := rt.AddConnection(c)
				require.NoError(t, err)
				f.srv.RegisterMethod(nid(id.Server), bridgeMethod, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
					file := topFile("urn:bridge", pubsub.UDPConnection("none", "opc.udp://239.0.0.9:4840", uint16(1)))
					_, sc := f.srv.UpdatePubSubConfiguration(ctx, file, false, []*ua.PubSubConfigurationRefDataType{remote.Ref(refMatch, refConn, 0, 0, 0)})
					return nil, sc
				})
			}, server.WithPubSub(nil), pubsubAdmins())
			want := ua.StatusOK
			if tc.denied {
				want = ua.StatusBadUserAccessDenied
			}
			require.Equal(t, want, psCall(t, f.secured(t, signAndEncrypt, "alice"), nid(id.Server), bridgeMethod).StatusCode)
			ref := remote.Ref(refMatch, refConn, 0, 0, 0)
			file := topFile("urn:other", pubsub.UDPConnection("none", "opc.udp://239.0.0.9:4840", uint16(1)))
			alice, bob := remote.New(f.secured(t, signAndEncrypt, "alice")), remote.New(f.secured(t, signAndEncrypt, "bob"))
			_, err := alice.UpdateConfiguration(ctx, file, []*ua.PubSubConfigurationRefDataType{ref}, false)
			if !tc.denied {
				require.NoError(t, err)
				require.Len(t, f.srv.PubSubDefaultSecurityKeyServices(), 1)
				return
			}
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
			require.Empty(t, f.srv.PubSubDefaultSecurityKeyServices())
			// Nothing is applied, or nothing is replaced.
			require.False(t, updateResult(t, alice, file, true, ref).ChangesApplied)
			require.True(t, updateResult(t, bob, file, false, ref).ChangesApplied)
			file.ConfigurationProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant("v")}}
			require.True(t, updateResult(t, alice, file, false, ref).ChangesApplied)
		})
	}
}
