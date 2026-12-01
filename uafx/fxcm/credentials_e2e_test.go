// SPDX-License-Identifier: MIT

package fxcm_test

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// untoldDialer dials sessions that do not tell whether their channel is encrypted.
type untoldDialer struct{ fxcm.Dialer }

func (d untoldDialer) Dial(ctx context.Context, addr fxcm.ServerAddress) (fxcm.Session, error) {
	s, err := d.Dialer.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	return struct{ fxcm.Session }{s}, nil
}

// TestEstablishCredentialsE2E: a set with the password of a broker is established over
// encrypted channels only: over others the AutomationComponents get no call with it, and
// the run fails with what is wrong. It is in no audit event and not in the events of the
// Observer.
func TestEstablishCredentialsE2E(t *testing.T) {
	t.Parallel()
	const password = "hunter2"
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	a := newACWith(t, "a", fxserver.ConnectionOptions{}, "", server.WithAuditing(true), testutil.EncryptedAs("urn:go-opcua:fxcm:a"))
	b := newACWith(t, "b", fxserver.ConnectionOptions{}, "", server.WithAuditing(true), testutil.EncryptedAs("urn:go-opcua:fxcm:b"))
	trusted := []opcua.Option{opcua.ApplicationURI(testpki.ClientAppURI), opcua.AutoReconnect(false), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey)}
	var acEvents []*serverEvents
	for _, x := range []*ac{a, b} {
		eps, err := opcua.GetEndpoints(ctx, x.url)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(eps[0].ServerCertificate)
		require.NoError(t, err)
		trusted = append(trusted, opcua.TrustedCertificates(cert))
		acEvents = append(acEvents, watchServerEvents(t, dial(t, x.url), ua.NewNumericNodeID(x.ns.Data, fxdataid.AuditUpdateMethodResultEventType), "InputArguments"))
	}
	encrypted := &fxcm.ClientDialer{Options: trusted, Certificate: p.ClientCert}
	for _, tc := range []struct {
		name   string
		dialer fxcm.Dialer
		mode   ua.MessageSecurityMode
		ok     bool
	}{
		{"None", nil, ua.MessageSecurityModeNone, false},
		{"Untold", untoldDialer{encrypted}, ua.MessageSecurityModeSignAndEncrypt, false},
		// Last: its PubSubConnections stay.
		{"Encrypted", encrypted, ua.MessageSecurityModeSignAndEncrypt, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &eventLog{}
			m := newManager(t, fxcm.Options{Observer: events, Dialer: tc.dialer, ApplicationURI: testpki.ClientAppURI})
			s := newCMServerWith(t, fxserver.ConnectionManagerOptions{Manager: m}, server.WithAuditing(true))
			cmEvents := watchServerEvents(t, s.c, ua.NewNumericNodeID(0, id.AuditClientUpdateMethodResultEventType), "InputArguments")
			conf := e2eConf(t, tc.name, a, b)
			for i := range conf.ServerAddresses {
				conf.ServerAddresses[i].SecurityMode = tc.mode
				model := conf.AutomationComponentConfigurations[i].CommunicationModelConfig.(*uafx.PubSubCommunicationModelConfiguration)
				model.PubSubConfiguration.Connections[0].ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant(password)}}
			}
			cfg, err := m.Add(conf)
			require.NoError(t, err)
			res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
			calls := events.of(fxcm.EventCall)
			withConfig := 0
			for _, c := range calls {
				b, err := ua.Encode(ua.MustVariant(c.InputArguments))
				require.NoError(t, err)
				require.NotContains(t, string(b), password)
				if c.Method == "EstablishConnections" && c.CommandMask&uafx.SetCommunicationConfigurationCmd != 0 {
					withConfig++
				}
			}
			if !tc.ok {
				require.Equal(t, fxcm.StateError, res.State)
				require.NotEmpty(t, res.Failures)
				for _, f := range res.Failures {
					require.Equal(t, ua.StatusBadSecurityModeInsufficient, f.Status, "%+v", f)
				}
				require.Zero(t, withConfig, "no call with it")
				for _, x := range []*ac{a, b} {
					_, ok := x.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "Pub")
					require.False(t, ok)
				}
				return
			}
			require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
			require.Equal(t, 2, withConfig)
			got := a.srv.PubSub().Configuration().Connections[0].ConnectionProperties
			require.Equal(t, password, got[0].Value.Value(), "the AutomationComponent has it")
			require.Eventually(t, func() bool { return len(cmEvents.all()) >= len(calls) && len(acEvents[0].all()) > 0 }, 10*time.Second, 10*time.Millisecond)
			for _, e := range [][]map[string]any{cmEvents.all(), acEvents[0].all(), acEvents[1].all()} {
				for _, f := range e {
					b, err := ua.Encode(ua.MustVariant(f["InputArguments"]))
					require.NoError(t, err)
					require.NotContains(t, string(b), password)
				}
			}
			require.Equal(t, fxcm.StateReady, process(t, m, uafx.ActionRemoveConnections, cfg.Key()).State)
		})
	}
}
