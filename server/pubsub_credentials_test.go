// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

const brokerResource = "mqtts://plant@broker"

func brokerCredential(name string, urls ...string) server.KeyCredential {
	return server.KeyCredential{Name: name, KeyCredential: pubsub.KeyCredential{
		ResourceURI: brokerResource, ProfileURI: pubsub.ProfileMQTTUserName, EndpointURLs: urls, CredentialID: "plant", Secret: "wr0ng-s3cret",
	}}
}

// TestKeyCredentials: a PubSubConnection authenticates with the KeyCredential
// its ResourceUri selects (OPC 10000-14 §6.4.2.2.1), also one that is replaced
// after it failed, and not to another broker. The Object of the KeyCredential
// (OPC 10000-12 §8.6.5) has no secret and no CredentialId.
func TestKeyCredentials(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := mqttbroker.New(mqttbroker.Options{Users: map[string]string{"plant": "g00d-s3cret"}})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	anyBroker := mqttbroker.New(mqttbroker.Options{})
	require.NoError(t, anyBroker.Start())
	cleanup.Register(t, anyBroker.Close)
	connection := func(name, url string) *ua.PubSubConnectionDataType {
		c := pubsub.MQTTConnection(name, url, uint16(1), pubsub.MappingJSON)
		c.TransportSettings = ua.NewExtensionObject(&ua.BrokerConnectionTransportDataType{ResourceURI: brokerResource, AuthenticationProfileURI: pubsub.ProfileMQTTUserName})
		return c
	}
	creds := []server.KeyCredential{brokerCredential("plant broker", b.URL())}
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles(),
		server.WithPubSub(pubsub.NewConfiguration(nil, connection("c", b.URL()), connection("other", anyBroker.URL())), pubsub.WithRetryInterval(20*time.Millisecond)),
		server.WithKeyCredentials(creds...))
	creds[0].EndpointURLs[0] = anyBroker.URL() // it has its own
	status := func(name string) pubsub.Status {
		for _, c := range srv.PubSub().Components() {
			if c.Kind == pubsub.KindConnection && c.Name == name {
				st, err := srv.PubSub().Status(c.ID)
				require.NoError(t, err)
				return st
			}
		}
		t.Fatal(name)
		return pubsub.Status{}
	}
	require.Eventually(t, func() bool {
		st := status("c")
		return st.State == ua.PubSubStateError && st.LastError != nil && strings.Contains(st.LastError.Error(), b.URL())
	}, 10*time.Second, 5*time.Millisecond, "the wrong secret")
	require.NotContains(t, status("c").LastError.Error(), "s3cret")
	require.ErrorIs(t, srv.SetKeyCredential("none", "u", "s"), ua.StatusBadNotFound)
	require.ErrorIs(t, srv.SetKeyCredential("plant broker", "", "s"), ua.StatusBadInvalidArgument)
	require.NoError(t, srv.SetKeyCredential("plant broker", "plant", "g00d-s3cret"))
	require.Eventually(t, func() bool { return status("c").State == ua.PubSubStateOperational }, 10*time.Second, 5*time.Millisecond)
	require.Equal(t, ua.PubSubStateError, status("other").State)
	require.Zero(t, anyBroker.ClientCount())

	c := testutil.NewTestClient(t, url)
	objs, err := c.Node(nid(id.KeyCredentialConfiguration)).ReferencedNodes(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassObject, true)
	require.NoError(t, err)
	require.Len(t, objs, 1)
	name, err := objs[0].BrowseName(ctx)
	require.NoError(t, err)
	require.Equal(t, "plant broker", name.Name)
	props, err := objs[0].ReferencedNodes(ctx, id.HasProperty, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	require.NoError(t, err)
	got := map[string]any{}
	for _, p := range props {
		name, err := p.BrowseName(ctx)
		require.NoError(t, err)
		v, err := p.Value(ctx)
		require.NoError(t, err)
		got[name.Name] = v.Value()
	}
	require.Equal(t, map[string]any{"ResourceUri": brokerResource, "ProfileUri": pubsub.ProfileMQTTUserName, "EndpointUrls": []string{b.URL()}, "ServiceStatus": ua.StatusOK}, got)
}

// TestKeyCredentials_RBAC: the Objects are for SecurityAdmin and ConfigureAdmin.
func TestKeyCredentials_RBAC(t *testing.T) {
	t.Parallel()
	for _, role := range []ua.WellKnownRole{ua.RoleSecurityAdmin, ua.RoleConfigureAdmin, ua.RoleOperator} {
		_, url := testutil.NewTestServer(t, testutil.AdminRoles(), server.WithPubSub(nil), server.WithKeyCredentials(brokerCredential("c", "mqtts://broker")),
			server.WithAccessController(server.NewRBACAccessController(nil)),
			server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID { return []*ua.NodeID{ua.RoleAnonymous.NodeID(), role.NodeID()} }))
		c := testutil.NewTestClient(t, url)
		objs, err := c.Node(nid(id.KeyCredentialConfiguration)).ReferencedNodes(context.Background(), id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassObject, true)
		require.NoError(t, err)
		require.Equal(t, role != ua.RoleOperator, len(objs) == 1, "%v", role)
	}
}

// TestKeyCredentialErrors: what is no KeyCredential (OPC 10000-12 §8.6.3), two
// that cannot be told apart, and a server without PubSub.
func TestKeyCredentialErrors(t *testing.T) {
	t.Parallel()
	one := brokerCredential("c", "mqtts://broker")
	for name, change := range map[string]func(c *server.KeyCredential) []server.KeyCredential{
		"name":      func(c *server.KeyCredential) []server.KeyCredential { c.Name = ""; return nil },
		"utf8":      func(c *server.KeyCredential) []server.KeyCredential { c.Name = "\xff"; return nil },
		"resource":  func(c *server.KeyCredential) []server.KeyCredential { c.ResourceURI = ""; return nil },
		"resource2": func(c *server.KeyCredential) []server.KeyCredential { c.ResourceURI = "%zz://"; return nil },
		"profile":   func(c *server.KeyCredential) []server.KeyCredential { c.ProfileURI = "x"; return nil },
		"id":        func(c *server.KeyCredential) []server.KeyCredential { c.CredentialID = ""; return nil },
		"endpoints": func(c *server.KeyCredential) []server.KeyCredential { c.EndpointURLs = nil; return nil },
		"endpoint":  func(c *server.KeyCredential) []server.KeyCredential { c.EndpointURLs = []string{"broker"}; return nil },
		"user": func(c *server.KeyCredential) []server.KeyCredential {
			c.EndpointURLs = []string{"mqtt://u:s3cret@b"}
			return nil
		},
		"same name": func(*server.KeyCredential) []server.KeyCredential {
			o := brokerCredential("c", "mqtts://broker")
			o.ResourceURI = "urn:other"
			return []server.KeyCredential{o}
		},
		"same pair": func(*server.KeyCredential) []server.KeyCredential {
			return []server.KeyCredential{brokerCredential("d", "mqtts://broker")}
		},
	} {
		c := one
		more := change(&c)
		_, err := server.New(server.EndPoint("localhost", 0), server.WithPubSub(nil), server.WithKeyCredentials(slices.Concat([]server.KeyCredential{c}, more)...))
		require.ErrorContains(t, err, "server: WithKeyCredentials", name)
		require.NotContains(t, err.Error(), "s3cret", name)
	}
	_, err := server.New(server.EndPoint("localhost", 0), server.WithKeyCredentials(one))
	require.ErrorContains(t, err, "needs WithPubSub")
	srv, err := server.New(server.EndPoint("localhost", 0))
	require.NoError(t, err)
	require.ErrorIs(t, srv.SetKeyCredential("c", "u", "s"), ua.StatusBadNotFound)
	require.Empty(t, srv.KeyCredentials(brokerResource))
}
