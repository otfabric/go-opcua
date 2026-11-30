// SPDX-License-Identifier: MIT

package fxcm_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sks"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// The push model of the SecurityKeyServer of a set (Part 81 §9.3, E.5; OPC
// 10000-14 §8.6, §8.7): the ConnectionManager adds the SecurityGroups and
// the PubSubKeyPushTargets of the set to the SKS after the
// AutomationComponents are configured, the SKS pushes the keys to them and
// the secured Connection carries data; removing the Connections removes
// both again.

// pushAC is an AutomationComponent that is a push target: over
// Basic256Sha256 SignAndEncrypt with a certificate of its own, for the SKS
// with the certificate of the test SKS.
type pushAC struct {
	*ac
	cert *x509.Certificate
	ring *security.KeyRing
}

func newPushAC(t *testing.T, name string, opts ...server.SKSOption) *pushAC {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	der, key, err := testpki.SelfSigned(name, "urn:go-opcua:fxcm:"+name)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	ring := security.NewKeyRing(sksGroup, security.Aes128CTR())
	rings := &security.KeyRings{}
	rings.Add(ring)
	a := buildAC(t, name, fxserver.ConnectionOptions{}, "", 0, func(srv *server.Server) {
		// Namespace 1 is that of the local server (Part 81 §14.2).
		opts = append(opts, server.SKSNamespace(server.NewNodeNameSpace(srv, srv.ApplicationURI())))
		require.NoError(t, srv.EnableSecurityKeyPush(rings, append(opts, server.SKSAuthorizer(security.AllowAll))...))
	},
		server.Certificate(der), server.PrivateKey(key),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.WithClientCertificateTrustList(p.ServerCert),
		server.WithPubSub(nil, pubsub.WithKeySource(sksGroup, ring)))
	return &pushAC{ac: a, cert: cert, ring: ring}
}

// newPusher is the KeyPusher of the SKS ks, with the application of the
// test SKS, for the targets.
func newPusher(t *testing.T, ks *security.KeyService, targets ...*pushAC) *security.KeyPusher {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	opts := []opcua.Option{opcua.Certificate(p.ServerCert), opcua.PrivateKey(p.ServerKey)}
	var certs []*x509.Certificate
	for _, x := range targets {
		certs = append(certs, x.cert)
	}
	d := &sks.PushDialer{Options: append(opts, opcua.TrustedCertificates(certs...)), Certificate: p.ServerCert}
	kp, err := security.NewKeyPusher(ks, security.KeyPusherConfig{Dial: d.Dial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = kp.Close() })
	return kp
}

// pushTo is the PubSubKeyPushTarget of a.
func pushTo(a *ac) *ua.PubSubKeyPushTargetDataType {
	return &ua.PubSubKeyPushTargetDataType{
		ApplicationURI: a.uri, EndpointURL: a.url, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RequestedKeyCount: 3, RetryInterval: 100, SecurityGroups: []string{sksGroup},
	}
}

// pushedConf is securedConf with the push model to a and b.
func pushedConf(t *testing.T, name string, a, b *ac, url string) *uafx.ConnectionConfigurationSetConf {
	t.Helper()
	conf := securedConf(t, name, a, b, url)
	s := conf.SecurityKeyServer
	s.UsePushModel, s.PubSubKeyPushTargets = true, []*ua.PubSubKeyPushTargetDataType{pushTo(a), pushTo(b)}
	return conf
}

// pushingSKS is the SecurityKeyServices of a group whose keys the test SKS
// pushes (OPC 10000-14 §6.2.5.4 Table 40: CLIENT, §9.1.3.3).
func pushingSKS() []*ua.EndpointDescription {
	return []*ua.EndpointDescription{{Server: &ua.ApplicationDescription{ApplicationURI: testpki.ServerAppURI, ApplicationType: ua.ApplicationTypeClient}}}
}

// acceptPush names the test SKS in the secured groups of conf.
func acceptPush(conf *uafx.ConnectionConfigurationSetConf) {
	for _, acc := range conf.AutomationComponentConfigurations {
		cfg := acc.CommunicationModelConfig.(*uafx.PubSubCommunicationModelConfiguration).PubSubConfiguration
		cfg.Connections[0].WriterGroups[0].SecurityKeyServices = pushingSKS()
		cfg.Connections[1].ReaderGroups[0].SecurityKeyServices = pushingSKS()
	}
}

func targetRecord(a *ac, url string, created bool, groups ...string) fxcm.PushTargetRecord {
	return fxcm.PushTargetRecord{Address: url, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, ServerURI: testpki.ServerAppURI, ApplicationURI: a.uri, Created: created, SecurityGroups: groups}
}

// TestSKSPushE2E: a remote SKS. The establish adds the SecurityGroup and the
// push targets (§6.7.3.2, E.5), the SKS pushes the keys (OPC 10000-14
// §8.6.2) and the SignAndEncrypt Connection carries data both ways. The
// removal of the Connections removes them (§6.7.3.3).
func TestSKSPushE2E(t *testing.T) {
	t.Parallel()
	ks := security.NewKeyService()
	a, b := newPushAC(t, "pusha"), newPushAC(t, "pushb")
	kp := newPusher(t, ks, a, b)
	s := startSKSServer(t, ks, server.SKSKeyPusher(kp))
	require.NoError(t, fxtest.SetValue(b.srv, b.id(fxtest.ConnActual), 17.0))
	m := newManager(t, fxcm.Options{SecurityKeyServer: remoteSKS(t)})
	conf := pushedConf(t, "Pushed", a.ac, b.ac, s.url)
	acceptPush(conf)
	cfg, err := m.Add(conf)
	require.NoError(t, err)
	k := cfg.Key()

	for i := range 2 {
		res := process(t, m, uafx.ActionEstablishConnectionsEnabled, k)
		require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
		assert.Equal(t, []fxcm.SecurityGroupRecord{record(s.url)}, m.SecurityGroups(), i)
		assert.ElementsMatch(t, []fxcm.PushTargetRecord{targetRecord(a.ac, s.url, true, sksGroup), targetRecord(b.ac, s.url, true, sksGroup)}, m.PushTargets(), i)
		for _, x := range []*pushAC{a, b} {
			st, ok := kp.PushTarget(x.uri)
			require.True(t, ok)
			assert.Equal(t, []string{sksGroup}, st.SecurityGroups)
			assert.Equal(t, x.url, st.EndpointURL)
			assert.Equal(t, ua.UserTokenTypeAnonymous, st.UserTokenType.TokenType)
			// The SecurityKeyServices of the set are its own.
			assert.Equal(t, ua.ApplicationTypeClient, x.srv.PubSub().Configuration().Connections[0].WriterGroups[0].SecurityKeyServices[0].Server.ApplicationType)
		}
		flows(t, a.ac, b.ac)
		if i == 0 {
			// A disable keeps them; establishing again finds them.
			res = process(t, m, uafx.ActionDisableConnections, k)
			require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
			assert.Len(t, kp.PushTargets(), 2)
		}
	}
	res := process(t, m, uafx.ActionRemoveConnections, k)
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	assert.Empty(t, kp.PushTargets())
	_, ok := ks.SecurityGroup(sksGroup)
	assert.False(t, ok)
	assert.Empty(t, m.PushTargets())
	assert.Empty(t, m.SecurityGroups())
}

// TestSKSPushRestartE2E: what a Manager added to the push targets is in its
// Store; a restarted Manager that keeps the endpoints in place finds it on
// the SKS, and removes it with the Connections.
func TestSKSPushRestartE2E(t *testing.T) {
	t.Parallel()
	ks := security.NewKeyService()
	// The AutomationComponents take keys from the SKS by their own
	// configuration, not by SecurityKeyServices of the set: endpoints with
	// these are not kept in place (design §6.6).
	trust := server.SKSConfiguration(func() *ua.PubSubConfigurationDataType {
		wg := &ua.WriterGroupDataType{SecurityMode: ua.MessageSecurityModeSignAndEncrypt, SecurityGroupID: sksGroup, SecurityKeyServices: pushingSKS()}
		return &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{{WriterGroups: []*ua.WriterGroupDataType{wg}}}}
	})
	a, b := newPushAC(t, "restarta", trust), newPushAC(t, "restartb", trust)
	kp := newPusher(t, ks, a, b)
	require.NoError(t, fxtest.SetValue(b.srv, b.id(fxtest.ConnActual), 17.0))
	local := &fxcm.LocalSKS{KeyService: ks, KeyPusher: kp}
	mem := &fxstore.MemoryStore{}
	m := newManager(t, fxcm.Options{Store: mem, SecurityKeyServer: local})
	url := "opc.tcp://sks.invalid:4840"
	cfg, err := m.Add(pushedConf(t, "Durable", a.ac, b.ac, url))
	require.NoError(t, err)
	k := cfg.Key()
	res := process(t, m, uafx.ActionEstablishConnectionsEnabled, k)
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	flows(t, a.ac, b.ac)
	assert.Len(t, storedKeys(t, mem, "push/"), 2)
	want := m.PushTargets()
	require.NoError(t, m.Close())

	m2 := newManager(t, fxcm.Options{Store: mem, SecurityKeyServer: local})
	assert.Equal(t, want, m2.PushTargets())
	require.Eventually(t, func() bool {
		st, _ := m2.Status(k)
		return slices.Equal([]fxcm.Ownership{fxcm.KnownOwned, fxcm.KnownOwned}, classes(st))
	}, 20*time.Second, 10*time.Millisecond)
	// A target the SKS lost meanwhile is added again by the run that keeps
	// the endpoints in place.
	require.NoError(t, kp.RemovePushTarget(a.uri))
	res = process(t, m2, uafx.ActionEstablishConnectionsEnabled, k)
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	assert.Len(t, res.Adopted, 2)
	assert.Len(t, kp.PushTargets(), 2)
	assert.Equal(t, want, m2.PushTargets())
	require.NoError(t, m2.Remove(context.Background(), k))
	assert.Empty(t, kp.PushTargets())
	assert.Empty(t, storedKeys(t, mem, "push/"))
	assert.Empty(t, storedKeys(t, mem, "sks/"))
}

// idlePusher is a KeyPusher that reaches no target.
func idlePusher(t *testing.T, ks *security.KeyService) *security.KeyPusher {
	t.Helper()
	kp, err := security.NewKeyPusher(ks, security.KeyPusherConfig{Dial: func(context.Context, security.PushTarget) (security.PushSession, error) {
		return nil, ua.StatusBadCommunicationError
	}})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = kp.Close() })
	return kp
}

// TestSKSPushShared: a push target two sets have stays until the second is
// removed, but loses the SecurityGroup only the first connected; of a target
// the SKS had before the Manager removes its connections only.
func TestSKSPushShared(t *testing.T) {
	t.Parallel()
	ks := security.NewKeyService()
	kp := idlePusher(t, ks)
	a, b := newAC(t, "a", fxserver.ConnectionOptions{}), newAC(t, "b", fxserver.ConnectionOptions{})
	c, d := newAC(t, "c", fxserver.ConnectionOptions{}), newAC(t, "d", fxserver.ConnectionOptions{})
	m := newManager(t, fxcm.Options{SecurityKeyServer: &fxcm.LocalSKS{KeyService: ks, KeyPusher: kp}})
	url := "opc.tcp://sks.invalid:4840"
	one := pushedConf(t, "One", a, b, url)
	other := group()
	other.Name, other.SecurityGroupID = "Other", "Other"
	one.SecurityKeyServer.SecurityGroups = append(one.SecurityKeyServer.SecurityGroups, other)
	one.SecurityKeyServer.PubSubKeyPushTargets[0].SecurityGroups = []string{sksGroup, "Other"}
	two := pushedConf(t, "Two", c, d, url)
	two.SecurityKeyServer.PubSubKeyPushTargets = []*ua.PubSubKeyPushTargetDataType{pushTo(a)}
	cfg1, err := m.Add(one)
	require.NoError(t, err)
	cfg2, err := m.Add(two)
	require.NoError(t, err)
	for _, k := range []fxcm.SetKey{cfg1.Key(), cfg2.Key()} {
		res := process(t, m, uafx.ActionEstablishConnectionsEnabled, k)
		require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	}
	require.ElementsMatch(t, []fxcm.PushTargetRecord{targetRecord(a, url, true, "Other", sksGroup), targetRecord(b, url, true, sksGroup)}, m.PushTargets())

	res := process(t, m, uafx.ActionRemoveConnections, cfg1.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	require.Equal(t, []fxcm.PushTargetRecord{targetRecord(a, url, true, sksGroup)}, m.PushTargets(), "the set Two has it")
	require.Len(t, kp.PushTargets(), 1)
	assert.Equal(t, []string{sksGroup}, kp.PushTargets()[0].SecurityGroups)
	res = process(t, m, uafx.ActionRemoveConnections, cfg2.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	assert.Empty(t, kp.PushTargets())
	assert.Empty(t, m.PushTargets())

	// Targets the SKS has, one with the SecurityGroup connected.
	local := &fxcm.LocalSKS{KeyService: ks, KeyPusher: kp}
	ctx := context.Background()
	_, err = local.AddSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, group())
	require.NoError(t, err)
	first := pushTo(a)
	first.SecurityGroups = nil
	created, connected, err := local.AddPushTarget(ctx, uafx.SecurityKeyServerAddress{}, first)
	require.NoError(t, err)
	assert.True(t, created)
	assert.Empty(t, connected)
	_, connected, err = local.AddPushTarget(ctx, uafx.SecurityKeyServerAddress{}, pushTo(b))
	require.NoError(t, err)
	assert.Equal(t, []string{sksGroup}, connected)
	res = process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg1.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	require.Equal(t, []fxcm.PushTargetRecord{targetRecord(a, url, false, "Other", sksGroup)}, m.PushTargets())
	res = process(t, m, uafx.ActionRemoveConnections, cfg1.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	assert.Empty(t, m.PushTargets())
	st, ok := kp.PushTarget(a.uri)
	require.True(t, ok, "not the Manager's")
	assert.Empty(t, st.SecurityGroups)
	st, _ = kp.PushTarget(b.uri)
	assert.Equal(t, []string{sksGroup}, st.SecurityGroups)
}

// TestSKSPushFailures: a set the push model cannot configure fails before an
// AutomationComponent is called (§10.25 ConnectionConfigurationSetInvalid);
// a failure of the SKS fails every Connection after they are configured,
// and RollbackOnError closes them (§6.8.2). What was added is recorded, and
// a removal that fails is made by the next one.
func TestSKSPushFailures(t *testing.T) {
	t.Parallel()
	ks := security.NewKeyService()
	kp := idlePusher(t, ks)
	a, b := newAC(t, "a", fxserver.ConnectionOptions{}), newAC(t, "b", fxserver.ConnectionOptions{})
	mem := &failing{Store: &fxstore.MemoryStore{}}
	m := newManager(t, fxcm.Options{Store: mem, SecurityKeyServer: &fxcm.LocalSKS{KeyService: ks, KeyPusher: kp}})
	url := "opc.tcp://sks.invalid:4840"
	for i, tc := range []struct {
		name string
		edit func(s *uafx.SecurityKeyServerAddressConf)
		fx   uafx.FxError
		st   ua.StatusCode
	}{
		{"pull model", func(s *uafx.SecurityKeyServerAddressConf) { s.UsePushModel = false }, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadNotSupported},
		{"nil", func(s *uafx.SecurityKeyServerAddressConf) { s.PubSubKeyPushTargets[1] = nil }, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadConfigurationError},
		{"folder", func(s *uafx.SecurityKeyServerAddressConf) {
			s.PubSubKeyPushTargets[1].PushTargetFolder = []string{""}
		}, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadConfigurationError},
		{"property", func(s *uafx.SecurityKeyServerAddressConf) {
			s.PubSubKeyPushTargets[1].PushTargetProperties = []*ua.KeyValuePair{nil}
		}, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadConfigurationError},
		{"keys", func(s *uafx.SecurityKeyServerAddressConf) { s.PubSubKeyPushTargets[1].RequestedKeyCount = 2 }, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadConfigurationError},
		{"interval", func(s *uafx.SecurityKeyServerAddressConf) { s.PubSubKeyPushTargets[1].RetryInterval = 0 }, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadConfigurationError},
		{"group", func(s *uafx.SecurityKeyServerAddressConf) { s.SecurityGroups[0].Name = "" }, uafx.FxErrorConnectionConfigurationSetInvalid, ua.StatusBadConfigurationError},
		{"unknown group", func(s *uafx.SecurityKeyServerAddressConf) {
			s.PubSubKeyPushTargets[1].SecurityGroups = []string{"unknown"}
		}, uafx.FxErrorExternalSksProcessingError, ua.StatusBadNotFound},
		{"policy", func(s *uafx.SecurityKeyServerAddressConf) {
			s.PubSubKeyPushTargets[1].SecurityPolicyURI = ua.SecurityPolicyURINone
		}, uafx.FxErrorExternalSksProcessingError, ua.StatusBadInvalidArgument},
		{"group of the SKS", func(s *uafx.SecurityKeyServerAddressConf) { s.SecurityGroups[0].SecurityPolicyURI = "urn:none" }, uafx.FxErrorExternalSksProcessingError, 0},
	} {
		conf := pushedConf(t, fmt.Sprintf("F%d", i), a, b, url)
		conf.RollbackOnError = true
		tc.edit(conf.SecurityKeyServer)
		cfg, err := m.Add(conf)
		require.NoError(t, err, tc.name)
		res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
		require.Equal(t, fxcm.StateError, res.State, tc.name)
		require.Len(t, res.Failures, 2, tc.name)
		for _, fl := range res.Failures {
			assert.Equal(t, tc.fx, fl.FxError, tc.name)
			if tc.st != 0 {
				assert.Equal(t, tc.st, fl.Status, tc.name)
			}
		}
		assert.Empty(t, a.endpoints(), tc.name)
		if tc.fx == uafx.FxErrorConnectionConfigurationSetInvalid {
			assert.Empty(t, kp.PushTargets(), tc.name)
			assert.Empty(t, m.SecurityGroups(), tc.name)
		}
		// The Connections that were not made are removed, with what the
		// Manager added to the SKS.
		res = process(t, m, uafx.ActionRemoveConnections, cfg.Key())
		require.Equal(t, fxcm.StateReady, res.State, "%s: %+v", tc.name, res.Failures)
		assert.Empty(t, kp.PushTargets(), tc.name)
		assert.Empty(t, m.PushTargets(), tc.name)
		require.NoError(t, m.Remove(context.Background(), cfg.Key()), tc.name)
	}

	// The record is not written: RuntimeError; not the Manager's.
	cfg, err := m.Add(pushedConf(t, "Store", a, b, url))
	require.NoError(t, err)
	mem.arm(storetest.FailNotCommitted, putsPrefix("push/"))
	res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)
	assert.Equal(t, uafx.FxErrorRuntimeError, res.Failures[0].FxError)
	assert.Empty(t, m.PushTargets())
	require.NoError(t, kp.RemovePushTarget(a.uri))

	// A removal that fails keeps the record; the next one makes it.
	res = process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	require.Len(t, m.PushTargets(), 2)
	mem.arm(storetest.FailNotCommitted, deletesPrefix("push/"))
	res = process(t, m, uafx.ActionRemoveConnections, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)
	require.Len(t, res.Failures, 1)
	assert.Equal(t, uafx.FxErrorRuntimeError, res.Failures[0].FxError)
	assert.Len(t, m.PushTargets(), 1)
	res = process(t, m, uafx.ActionRemoveConnections, cfg.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	assert.Empty(t, m.PushTargets())
	assert.Empty(t, storedKeys(t, mem, "push/"))

	// A Manager whose SecurityKeyServer has no push model keeps the records
	// and says so.
	res = process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	require.NoError(t, m.Close())
	m2 := newManager(t, fxcm.Options{Store: mem, SecurityKeyServer: &fxcm.LocalSKS{KeyService: ks}})
	res = process(t, m2, uafx.ActionRemoveConnections, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)
	require.Len(t, res.Failures, 2)
	assert.Equal(t, uafx.FxErrorConnectionConfigurationSetInvalid, res.Failures[0].FxError)
	assert.Equal(t, ua.StatusBadNotSupported, res.Failures[0].Status)
	assert.Len(t, m2.PushTargets(), 2)
	res = process(t, m2, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)
	assert.Equal(t, ua.StatusBadNotSupported, res.Failures[0].Status)
	require.NoError(t, m2.Close())

	// An SKS that refuses the removal: ExternalSksProcessingError.
	require.NoError(t, kp.Close())
	m3 := newManager(t, fxcm.Options{Store: mem, SecurityKeyServer: &fxcm.LocalSKS{KeyService: ks, KeyPusher: kp}})
	res = process(t, m3, uafx.ActionRemoveConnections, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)
	require.Len(t, res.Failures, 2)
	assert.Equal(t, uafx.FxErrorExternalSksProcessingError, res.Failures[0].FxError)
	assert.Equal(t, ua.StatusBadInvalidState, res.Failures[0].Status)
	assert.Len(t, m3.PushTargets(), 2)
}

// TestRemoteSKSPush: the push Methods of a remote SKS add, find (OPC
// 10000-14 §8.7.2: Good_DataIgnored), connect, disconnect and remove; what
// is not there is no error.
func TestRemoteSKSPush(t *testing.T) {
	t.Parallel()
	ks := security.NewKeyService()
	kp := idlePusher(t, ks)
	s := startSKSServer(t, ks, server.SKSKeyPusher(kp))
	r := remoteSKS(t)
	ctx := context.Background()
	at := uafx.SecurityKeyServerAddress{Address: s.url, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, ServerURI: testpki.ServerAppURI, UsePushModel: true}
	_, err := r.AddSecurityGroup(ctx, at, group())
	require.NoError(t, err)
	target := pushTo(&ac{uri: "urn:t", url: "opc.tcp://localhost:1"})
	target.SecurityGroups = nil
	created, connected, err := r.AddPushTarget(ctx, at, target)
	require.NoError(t, err)
	assert.True(t, created)
	assert.Empty(t, connected)
	target.SecurityGroups = []string{sksGroup}
	for i, want := range [][]string{{sksGroup}, nil} { // the second: Good_EntryReplaced
		created, connected, err = r.AddPushTarget(ctx, at, target)
		require.NoError(t, err)
		assert.False(t, created)
		assert.Equal(t, want, connected, i)
	}
	target.SecurityGroups = []string{"unknown"}
	_, _, err = r.AddPushTarget(ctx, at, target)
	assert.ErrorIs(t, err, ua.StatusBadNoMatch)
	target.RequestedKeyCount = 4
	_, _, err = r.AddPushTarget(ctx, at, target)
	assert.ErrorIs(t, err, ua.StatusBadNodeIDExists)
	_, _, err = r.AddPushTarget(ctx, at, nil)
	assert.ErrorIs(t, err, fxcm.ErrConfig)

	require.NoError(t, r.DisconnectSecurityGroups(ctx, at, "urn:t", []string{sksGroup, "unknown"}))
	st, _ := kp.PushTarget("urn:t")
	assert.Empty(t, st.SecurityGroups)
	require.NoError(t, r.DisconnectSecurityGroups(ctx, at, "urn:t", []string{"unknown"}))
	require.NoError(t, r.DisconnectSecurityGroups(ctx, at, "urn:u", []string{sksGroup}))
	for range 2 {
		require.NoError(t, r.RemovePushTarget(ctx, at, "urn:t"))
		assert.Empty(t, kp.PushTargets())
	}
	down := uafx.SecurityKeyServerAddress{Address: "opc.tcp://127.0.0.1:1"}
	_, _, err = r.AddPushTarget(ctx, down, pushTo(&ac{uri: "urn:t", url: "opc.tcp://localhost:1"}))
	assert.ErrorIs(t, err, fxcm.ErrSKSConnection)
	assert.ErrorIs(t, r.DisconnectSecurityGroups(ctx, down, "urn:t", nil), fxcm.ErrSKSConnection)
	assert.ErrorIs(t, r.RemovePushTarget(ctx, down, "urn:t"), fxcm.ErrSKSConnection)
}

// TestRemoteSKSPushFolder: a push target with a PushTargetFolder is in that folder
// of the SKS (OPC 10000-14 §6.2.12.3, §8.7.1), which the Manager neither adds nor
// removes.
func TestRemoteSKSPushFolder(t *testing.T) {
	t.Parallel()
	ks := security.NewKeyService()
	kp := idlePusher(t, ks)
	s := startSKSServer(t, ks, server.SKSKeyPusher(kp))
	r := remoteSKS(t)
	ctx := context.Background()
	at := uafx.SecurityKeyServerAddress{Address: s.url, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, ServerURI: testpki.ServerAppURI, UsePushModel: true}
	_, err := r.AddSecurityGroup(ctx, at, group())
	require.NoError(t, err)
	target := pushTo(&ac{uri: "urn:t", url: "opc.tcp://localhost:1"})
	target.PushTargetFolder = []string{"f", "g"}
	require.NoError(t, kp.AddFolder("f"))
	_, _, err = r.AddPushTarget(ctx, at, target)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	require.Empty(t, kp.PushTargets())
	require.NoError(t, kp.AddFolder("f", "g"))
	for i, want := range []bool{true, false} {
		created, _, err := r.AddPushTarget(ctx, at, target)
		require.NoError(t, err)
		assert.Equal(t, want, created, i)
	}
	st, _ := kp.PushTarget("urn:t")
	assert.Equal(t, []string{"f", "g"}, st.Folder)
	assert.Equal(t, []string{sksGroup}, st.SecurityGroups)
	require.NoError(t, r.DisconnectSecurityGroups(ctx, at, "urn:t", []string{sksGroup}))
	st, _ = kp.PushTarget("urn:t")
	assert.Empty(t, st.SecurityGroups)
	require.NoError(t, r.RemovePushTarget(ctx, at, "urn:t"))
	assert.Empty(t, kp.PushTargets())
	assert.Len(t, kp.Folders(), 2)
}
