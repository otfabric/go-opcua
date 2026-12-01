// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

const psBrokerResource = "urn:otfabric:test:conformance:broker"

func psKeyCredential() server.KeyCredential {
	return server.KeyCredential{Name: "broker", KeyCredential: pubsub.KeyCredential{
		ResourceURI: psBrokerResource, ProfileURI: pubsub.ProfileMQTTUserName, EndpointURLs: []string{"mqtts://broker:8883"},
		CredentialID: "plant", Secret: "conformance-secret",
	}}
}

// TestPubSub_ConfigurationTopOptions: the DefaultSecurityKeyServices and the
// ConfigurationProperties of the options are in the PubSubConfiguration file
// (OPC 10000-14 §6.2.12.4).
func TestPubSub_ConfigurationTopOptions(t *testing.T) {
	parallel(t)
	_, url := newServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(nil),
		server.WithPubSubDefaultSecurityKeyServices(&ua.EndpointDescription{
			Server:       &ua.ApplicationDescription{ApplicationURI: "urn:sks", ApplicationType: ua.ApplicationTypeServer},
			SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		}),
		server.WithPubSubConfigurationProperties(&ua.KeyValuePair{Key: &ua.QualifiedName{Name: "line"}, Value: ua.MustVariant("7")}))
	file, err := remote.New(testutil.NewEncryptedClient(t, url)).ReadConfiguration(context.Background())
	require.NoError(t, err)
	require.Len(t, file.DefaultSecurityKeyServices, 1)
	require.Equal(t, "urn:sks", file.DefaultSecurityKeyServices[0].Server.ApplicationURI)
	require.Len(t, file.ConfigurationProperties, 1)
	require.Equal(t, "7", file.ConfigurationProperties[0].Value.Value())
}

// TestPubSub_KeyCredentials: the KeyCredentials of a server are Objects
// without their secret (OPC 10000-12 §8.6.5).
func TestPubSub_KeyCredentials(t *testing.T) {
	parallel(t)
	ctx := context.Background()
	_, url := newServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(nil), server.WithKeyCredentials(psKeyCredential()))
	c := newClient(t, url)
	objs, err := c.Node(ua.NewNumericNodeID(0, id.KeyCredentialConfiguration)).ReferencedNodes(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassObject, true)
	require.NoError(t, err)
	require.Len(t, objs, 1)
	props, err := objs[0].ReferencedNodes(ctx, id.HasProperty, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	require.NoError(t, err)
	require.NotEmpty(t, props)
	found := false
	for _, p := range props {
		name, err := p.BrowseName(ctx)
		require.NoError(t, err)
		v, err := p.Value(ctx)
		if name.Name == "ServiceStatus" {
			require.ErrorIs(t, err, ua.StatusBadWaitingForInitialData, "no connection uses it")
			continue
		}
		require.NoError(t, err, name.Name)
		require.NotEqual(t, "conformance-secret", v.Value())
		found = found || v.Value() == psBrokerResource
	}
	require.True(t, found, "ResourceUri")
}

// TestPubSub_ManagedKeyCredentials: CreateCredential and DeleteCredential are
// for the SecurityAdmin over an encrypted channel (OPC 10000-12 §8.6.3, §8.6.8),
// and so is GetEncryptingKey (§8.6.6), for a secret of UpdateCredential (§8.6.7).
func TestPubSub_ManagedKeyCredentials(t *testing.T) {
	parallel(t)
	ctx := context.Background()
	saved := make(chan []server.KeyCredential, 4)
	_, url := newServer(t, conformkit.SecureServerOpts(t, testutil.AdminRoles(), server.WithPubSub(nil),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(conformkit.UserValidator),
		server.WithAccessController(server.NewRBACAccessController(nil)),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := server.DefaultRoleMapper(tok)
			if _, ok := tok.(*ua.UserNameIdentityToken); ok {
				roles = append(roles, ua.RoleSecurityAdmin.NodeID())
			}
			return roles
		}),
		server.WithManagedKeyCredentials(func(_ context.Context, creds []server.KeyCredential) error {
			saved <- creds
			return nil
		}))...)
	const policy = ua.SecurityPolicyURIBasic256Sha256
	client := func(mode ua.MessageSecurityMode, auth ua.UserTokenType) *opcua.Client {
		opts := conformkit.SecureClientOpts(t, endpointFor(t, url, policy, mode), auth)
		if auth == ua.UserTokenTypeUserName {
			opts = append(opts, opcua.AuthUsername("alice", "wonderland"))
		}
		return newClient(t, url, opts...)
	}
	folder := ua.NewNumericNodeID(0, id.KeyCredentialConfiguration)
	in := &uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialInput{Name: "broker", ResourceURI: psBrokerResource,
		ProfileURI: pubsub.ProfileMQTTUserName, EndpointURLs: []string{"mqtts://broker:8883"}}
	create := func(c *opcua.Client) (*uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialOutput, error) {
		return uamethod.CallKeyCredentialConfigurationFolderTypeCreateCredential(ctx, c, folder, ua.NewNumericNodeID(0, id.KeyCredentialConfigurationCreateCredential), in)
	}
	_, err := create(client(ua.MessageSecurityModeSignAndEncrypt, ua.UserTokenTypeAnonymous))
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = create(client(ua.MessageSecurityModeSign, ua.UserTokenTypeUserName))
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)

	admin := client(ua.MessageSecurityModeSignAndEncrypt, ua.UserTokenTypeUserName)
	out, err := create(admin)
	require.NoError(t, err)
	creds := <-saved
	require.Len(t, creds, 1)
	require.Equal(t, psBrokerResource, creds[0].ResourceURI)
	_, err = gds.New(client(ua.MessageSecurityModeSign, ua.UserTokenTypeUserName)).GetEncryptingKey(ctx, out.CredentialNodeID, "", "")
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
	require.NoError(t, gds.New(admin).UpdateKeyCredential(ctx, out.CredentialNodeID, &gds.KeyCredentialUpdate{CredentialID: "line1", Secret: []byte("s3cret"), Encrypt: true}))
	require.Equal(t, "s3cret", (<-saved)[0].Secret)
	require.NoError(t, uamethod.CallKeyCredentialConfigurationTypeDeleteCredential(ctx, admin, out.CredentialNodeID, nil))
	require.Empty(t, <-saved)
}
