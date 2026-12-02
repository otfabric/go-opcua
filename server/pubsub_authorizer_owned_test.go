// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubAuthorizerOwnedCaller: the PubSubAuthorizer gets a copy of the
// MethodCaller. What it changes there is not what the server checks afterwards:
// a broker password still needs an encrypted channel (Part 14 §8.3.2).
func TestPubSubAuthorizerOwnedCaller(t *testing.T) {
	for _, change := range []bool{false, true} {
		asked := 0
		_, surl := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(nil), server.WithPubSubAuthorizer(func(_ context.Context, c *server.MethodCaller, _ string) ua.StatusCode {
			asked++
			if change {
				c.SecurityMode = ua.MessageSecurityModeSignAndEncrypt
				c.Roles = append(c.Roles, ua.RoleSecurityAdmin.NodeID())
			}
			return ua.StatusOK
		}))
		c := testutil.NewTestClient(t, surl)
		conn := pubsub.MQTTConnection("m", "mqtt://127.0.0.1:1", uint16(1), pubsub.MappingUADP)
		conn.ConnectionProperties = append(conn.ConnectionProperties, &ua.KeyValuePair{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant("secret")})
		res, err := c.Call(context.Background(), &ua.CallMethodRequest{ObjectID: nid(id.PublishSubscribe), MethodID: nid(id.PublishSubscribeAddConnection), InputArguments: []*ua.Variant{eoArg(conn)}})
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, res.StatusCode, change)
		require.Positive(t, asked)
	}
}
