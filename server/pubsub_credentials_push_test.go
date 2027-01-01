// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// syncBuffer is a log.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// watchCredentialAudit subscribes c to the KeyCredentialAuditEventType events.
func watchCredentialAudit(t *testing.T, c *opcua.Client) <-chan []*ua.Variant {
	t.Helper()
	b := ua.NewEventFilter().SelectPaths("EventType", "ResourceUri", "Status", "InputArguments", "Message")
	b.Where(&ua.ContentFilterElement{
		FilterOperator: ua.FilterOperatorOfType,
		FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(nid(id.KeyCredentialAuditEventType))})},
	})
	sub, ch, err := c.NewSubscription().Interval(20*time.Millisecond).MonitorEvents(b.Build(), nid(id.Server)).Start(context.Background())
	require.NoError(t, err)
	out := make(chan []*ua.Variant, 64)
	done, exited := make(chan struct{}), make(chan struct{})
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	cleanup.Register(t, func() { close(done); <-exited })
	go func() {
		defer close(exited)
		for {
			select {
			case <-done:
				return
			case msg := <-ch:
				if msg == nil {
					return
				}
				if enl, ok := msg.Value.(*ua.EventNotificationList); ok {
					for _, e := range enl.Events {
						out <- e.EventFields
					}
				}
			}
		}
	}()
	return out
}

// TestManagedKeyCredentials: a SecurityAdmin gives a server the KeyCredential of
// a broker over an encrypted channel (OPC 10000-12 §8.6): the ServiceStatus tells
// whether it is the right one, and the audit events are for the SecurityAdmin
// only, also without an EventAccessController. The secret is in no log, event or
// node.
func TestManagedKeyCredentials(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ctrl server.AccessController
	}{{"RBAC", server.NewRBACAccessController(nil)}, {"default", server.DefaultAccessController{}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testManagedKeyCredentials(t, tc.ctrl)
		})
	}
}

func testManagedKeyCredentials(t *testing.T, ctrl server.AccessController) {
	ctx := context.Background()
	b := mqttbroker.New(mqttbroker.Options{Users: map[string]string{"plant": "g00d-s3cret"}})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	conn := pubsub.MQTTConnection("c", b.URL(), uint16(1), pubsub.MappingJSON)
	conn.TransportSettings = ua.NewExtensionObject(&ua.BrokerConnectionTransportDataType{ResourceURI: brokerResource})
	p, err := testpki.Get()
	require.NoError(t, err)
	var logs syncBuffer
	var saved []server.KeyCredential
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.Certificate(p.ServerCert), server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(), server.EnableSecurity(basic256Sha256, ua.MessageSecurityModeSign), server.EnableSecurity(basic256Sha256, signAndEncrypt),
		testutil.TrustTestClients(),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, pass string) error {
			if testUsers[user] != pass {
				return errUnknownLogin
			}
			return nil
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := []*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleAuthenticatedUser.NodeID(), ua.RoleConfigureAdmin.NodeID()}
			if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "alice" {
				roles = append(roles, ua.RoleSecurityAdmin.NodeID())
			}
			return roles
		}),
		server.WithAccessController(ctrl), server.WithAuditing(true),
		server.WithSlogLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})})),
		server.WithPubSub(pubsub.NewConfiguration(nil, conn), pubsub.WithRetryInterval(20*time.Millisecond)),
		server.WithManagedKeyCredentials(func(_ context.Context, creds []server.KeyCredential) error {
			saved = creds
			return nil
		}))
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	url := fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
	alice, bob := connect(t, url, basic256Sha256, signAndEncrypt, "alice"), connect(t, url, basic256Sha256, signAndEncrypt, "bob")
	signed := connect(t, url, basic256Sha256, ua.MessageSecurityModeSign, "alice")
	events, none := watchCredentialAudit(t, alice), watchCredentialAudit(t, bob)

	in := &uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialInput{Name: "plant broker", ResourceURI: brokerResource, ProfileURI: pubsub.ProfileMQTTUserName, EndpointURLs: []string{b.URL()}}
	create := func(c *opcua.Client) (*uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialOutput, error) {
		return uamethod.CallKeyCredentialConfigurationFolderTypeCreateCredential(ctx, c, nid(id.KeyCredentialConfiguration), nid(id.KeyCredentialConfigurationCreateCredential), in)
	}
	_, err = create(bob)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = create(signed)
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
	out, err := create(alice)
	require.NoError(t, err)
	obj := out.CredentialNodeID
	status := func() (*ua.DataValue, ua.StatusCode) {
		node, err := alice.Node(obj).TranslateBrowsePathInNamespaceToNodeID(ctx, 0, "ServiceStatus")
		require.NoError(t, err)
		res, err := alice.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: node, AttributeID: ua.AttributeIDValue}}})
		require.NoError(t, err)
		dv := res.Results[0]
		if dv.Value == nil {
			return dv, dv.Status
		}
		st, _ := dv.Value.Value().(ua.StatusCode)
		return dv, st
	}
	dv, _ := status()
	require.Equal(t, ua.StatusBadWaitingForInitialData, dv.Status)
	credential := func(secret string) *uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput {
		return &uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput{CredentialID: "plant", CredentialSecret: []byte(secret)}
	}
	update := func(c *opcua.Client, secret string) error {
		return uamethod.CallKeyCredentialConfigurationTypeUpdateCredential(ctx, c, obj, nil, credential(secret))
	}
	require.ErrorIs(t, update(bob, "g00d-s3cret"), ua.StatusBadUserAccessDenied)
	// The client does not send it; the server refuses one that does.
	require.ErrorIs(t, update(signed, "g00d-s3cret"), uamethod.ErrNotEncrypted)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient,
		callRaw(t, signed, obj, uamethod.KeyCredentialConfigurationTypeUpdateCredential.NodeID(0), credential("g00d-s3cret").Pack()...).StatusCode)
	require.NoError(t, update(alice, "wr0ng-s3cret"))
	require.Eventually(t, func() bool { _, st := status(); return st == ua.StatusBadIdentityTokenRejected }, 20*time.Second, 5*time.Millisecond)
	require.NoError(t, update(alice, "g00d-s3cret"))
	require.Eventually(t, func() bool {
		dv, st := status()
		return dv.Status == ua.StatusOK && dv.Value != nil && st == ua.StatusOK
	}, 20*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return b.ClientCount() == 1 }, 10*time.Second, 5*time.Millisecond)
	require.Equal(t, "g00d-s3cret", saved[0].Secret)

	audited := func(typ uint32, ok ...bool) {
		t.Helper()
		for _, want := range ok {
			select {
			case ev := <-events:
				require.True(t, nid(typ).Equal(ev[0].Value().(*ua.NodeID)), "%v", ev[0].Value())
				require.Equal(t, brokerResource, ev[1].Value())
				require.Equal(t, want, ev[2].Value())
				for _, v := range ev[3].Value().([]*ua.Variant) {
					require.NotContains(t, fmt.Sprintf("%s", v.Value()), "s3cret")
				}
				require.NotContains(t, ev[4].Value().(*ua.LocalizedText).Text, "s3cret")
			case <-time.After(10 * time.Second):
				t.Fatal("no audit event")
			}
		}
	}
	audited(id.KeyCredentialUpdatedAuditEventType, false, false, true, true)
	require.ErrorIs(t, uamethod.CallKeyCredentialConfigurationTypeDeleteCredential(ctx, bob, obj, nil), ua.StatusBadUserAccessDenied)
	// Before the next call: who may receive an event is decided once, and not in
	// favour of an event whose Node is deleted meanwhile (docs/security.md).
	audited(id.KeyCredentialDeletedAuditEventType, false)
	require.NoError(t, uamethod.CallKeyCredentialConfigurationTypeDeleteCredential(ctx, alice, obj, nil))
	audited(id.KeyCredentialDeletedAuditEventType, true)
	require.Empty(t, saved)
	_, err = alice.Node(obj).BrowseName(ctx)
	require.ErrorIs(t, err, ua.StatusBadNodeIDUnknown)

	require.Empty(t, none, "bob is no SecurityAdmin")
	require.NotContains(t, logs.String(), "s3cret")
}

// TestManagedKeyCredentialsErrors: the option needs a way to keep the
// KeyCredentials, and the configuration of WithPubSub.
func TestManagedKeyCredentialsErrors(t *testing.T) {
	t.Parallel()
	save := func(context.Context, []server.KeyCredential) error { return nil }
	_, err := server.New(server.WithManagedKeyCredentials(nil))
	require.ErrorContains(t, err, "no save function")
	bad := brokerCredential("c")
	_, err = server.New(server.WithManagedKeyCredentials(save, bad))
	require.ErrorContains(t, err, "EndpointUrls")
	_, err = server.New(server.EndPoint("localhost", 0), server.WithManagedKeyCredentials(save))
	require.ErrorContains(t, err, "needs WithPubSub")
	created := brokerCredential("c", "mqtts://broker")
	created.CredentialID, created.Secret = "", "" // by CreateCredential
	_, err = server.New(server.EndPoint("localhost", 0), server.WithPubSub(nil), server.WithManagedKeyCredentials(save, created))
	require.NoError(t, err)
}
