// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/internal/testutil/skscases"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

func withAppKeyGroup(services []*ua.EndpointDescription) *ua.PubSubConnectionDataType {
	g := pubsub.Secure(pubsub.WriterGroup("G", 99, time.Second), ua.MessageSecurityModeSignAndEncrypt, "sg")
	g.SecurityKeyServices = services
	return pubsub.AttachWriterGroups(pubsub.UDPConnection("App", "opc.udp://239.0.0.1:14840", uint16(78)), g)
}

// withKeyServices is a request whose groups use the SecurityGroup "sg".
func (f *fx) withKeyServices(name string, writer, reader []*ua.EndpointDescription) *uafx.EstablishConnectionsRequest {
	req := withoutConfiguration(f.persistentRequest(name))
	cfg := req.CommunicationConfigurations[0].PubSubConfiguration
	wg, rg := cfg.Connections[0].WriterGroups[0], cfg.Connections[1].ReaderGroups[0]
	pubsub.Secure(wg, ua.MessageSecurityModeSignAndEncrypt, "sg").SecurityKeyServices = writer
	pubsub.Secure(rg, ua.MessageSecurityModeSignAndEncrypt, "sg").SecurityKeyServices = reader
	return req
}

// TestKeyServicesEstablish: EstablishConnections takes groups that share a SecurityGroup
// of one Security Key Service, with each other and with those of the application,
// and refuses a SecurityGroupId under two of them, with nothing changed and nothing
// stored.
func TestKeyServicesEstablish(t *testing.T) {
	t.Parallel()
	for _, tc := range skscases.Cases() {
		if tc.WithoutApplication {
			continue // refused as the SecurityKeyServices of a file
		}
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			for where, app := range map[string]bool{"in one request": false, "with the application": true} {
				if app && !slices.Contains([]string{"equal", "other order of the instances", "one empty and the default", "another SKS", "another than the default"}, tc.Name) {
					continue // the same check
				}
				f := newFXWith(t, func(srv *server.Server) (fxserver.Namespaces, uint16, error) { return fxtest.PrepareConnections(srv) },
					fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, server.WithPubSubDefaultSecurityKeyServices(tc.Defaults...))
				req := f.withKeyServices("P", tc.A, tc.B)
				if app {
					_, err := f.srv.PubSub().AddConnection(withAppKeyGroup(tc.A))
					require.NoError(t, err)
					req = f.withKeyServices("P", tc.B, tc.B)
				}
				before, err := ua.Encode(f.srv.PubSub().Configuration())
				require.NoError(t, err)
				res := f.establish(t, req)
				if tc.Shared {
					require.Equal(t, ua.StatusOK, res.Status, where)
					continue
				}
				require.Equal(t, ua.StatusUncertain, res.Status, where)
				require.Contains(t, res.CommunicationConfigurationResults[0].ReferenceResults, ua.StatusBadConfigurationError, where)
				after, err := ua.Encode(f.srv.PubSub().Configuration())
				require.NoError(t, err)
				require.Equal(t, before, after, where)
				require.Nil(t, f.endpointNamed("P"), where)
				require.Equal(t, 0, f.conns.Persistence().Records, where)
			}
		})
	}
}

// TestKeyServicesQuarantine: a persistent endpoint whose SecurityGroupId the
// application uses with another Security Key Service after a restart is quarantined,
// and RetryRestore restores it once the application does not; with the same one it
// is restored.
func TestKeyServicesQuarantine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	x, y := []*ua.EndpointDescription{skscases.Pull("urn:x")}, []*ua.EndpointDescription{skscases.Pull("urn:y")}
	for name, services := range map[string][]*ua.EndpointDescription{"same": x, "other": y} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
			f := newFX(t, opts)
			require.Equal(t, ua.StatusOK, f.establish(t, f.withKeyServices("P", x, x)).Status)
			f.stop(t)
			f = newFXWith(t, func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
				ns, idx, err := fxtest.PrepareConnections(srv)
				if err == nil {
					_, err = srv.PubSub().AddConnection(withAppKeyGroup(services))
				}
				return ns, idx, err
			}, opts)
			q := f.conns.Quarantined()
			if name == "same" {
				require.Empty(t, q)
				return
			}
			require.Len(t, q, 1)
			require.True(t, q[0].Retryable)
			require.Contains(t, q[0].Reason, `the SecurityGroup "sg"`)
			_, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
			require.False(t, ok)
			require.ErrorContains(t, f.conns.RetryRestore(ctx, q[0].ID), `the SecurityGroup "sg"`)
			cid, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "App")
			require.True(t, ok)
			require.NoError(t, f.srv.PubSub().RemoveConnection(cid))
			require.NoError(t, f.conns.RetryRestore(ctx, q[0].ID))
			_, ok = f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
			require.True(t, ok)
		})
	}
}
