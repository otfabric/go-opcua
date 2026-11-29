// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

func defaultSKS(uri string, typ ua.ApplicationType) *ua.EndpointDescription {
	return &ua.EndpointDescription{Server: &ua.ApplicationDescription{ApplicationURI: uri, ApplicationType: typ}, SecurityMode: signAndEncrypt}
}

func kvPair(name string, v any) *ua.KeyValuePair {
	return &ua.KeyValuePair{Key: &ua.QualifiedName{Name: name}, Value: ua.MustVariant(v)}
}

// TestPubSubTopOptions: the DefaultSecurityKeyServices and the
// ConfigurationProperties of the options are those of the configuration
// (OPC 10000-14 §6.2.12.4): in the file, for the groups without
// SecurityKeyServices, and until a CloseAndUpdate or a stored configuration
// replaces them.
func TestPubSubTopOptions(t *testing.T) {
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	var st *pubsubstore.Store
	start := func(opts ...server.Option) *cfgSKS {
		t.Helper()
		var err error
		st, err = pubsubstore.Open(ctx, backend, pubsubstore.Options{Owner: psOwner})
		require.NoError(t, err)
		return startCfgSKS(t, newKeyService(t), pubsubsec.KeyPusherConfig{}, append(opts, server.WithPubSubStore(st))...)
	}
	s := start(server.WithPubSubDefaultSecurityKeyServices(defaultSKS(testpki.ClientAppURI, ua.ApplicationTypeClient)),
		server.WithPubSubConfigurationProperties(kvPair("a", "1"), kvPair("Password", "pw"), kvPair("a", "2")))
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	r := remote.New(alice)
	file, err := r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Equal(t, testpki.ClientAppURI, file.DefaultSecurityKeyServices[0].Server.ApplicationURI)
	require.Len(t, file.ConfigurationProperties, 1)
	require.Equal(t, "2", file.ConfigurationProperties[0].Value.Value())
	require.Len(t, s.srv.PubSubDefaultSecurityKeyServices(), 1)

	// The caller is the SKS of a group without SecurityKeyServices.
	s.rings.Add(pubsubsec.NewKeyRing("sg1", pubsubsec.Aes256CTR()))
	k, err := s.ks.GetSecurityKeys("sg1", 0, 0)
	require.NoError(t, err)
	g := pubsub.ReaderGroup("rg")
	g.SecurityMode, g.SecurityGroupID = ua.MessageSecurityModeSign, "sg1"
	conn := pubsub.UDPConnection("c", pubsubUDPURL(t), uint16(1))
	conn.ReaderGroups = []*ua.ReaderGroupDataType{g}
	require.True(t, updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{conn}}, true,
		remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refAdd, refRG, 0, 0, 0)).ChangesApplied)
	require.Equal(t, ua.StatusOK, call(t, alice, pubSubID, setKeysID, "sg1", k.SecurityPolicyURI, uint32(1), k.Keys[0], [][]byte{}, 1000.0, 60_000.0).StatusCode)

	// The file replaces them, and so does the store at the next start.
	require.True(t, updateResult(t, r, topFile("urn:other", conn), true, remote.Ref(refMatch, refConn, 0, 0, 0)).ChangesApplied)
	require.NoError(t, s.srv.Close())
	require.NoError(t, st.Close())
	s = start(server.WithPubSubDefaultSecurityKeyServices(defaultSKS("urn:first", ua.ApplicationTypeServer)),
		server.WithPubSubConfigurationProperties(kvPair("b", "1")))
	cleanup.Register(t, func() { _ = st.Close() })
	require.Equal(t, "urn:other", s.srv.PubSubDefaultSecurityKeyServices()[0].Server.ApplicationURI)
	file, err = remote.New(connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")).ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, file.ConfigurationProperties, 1)
	require.Equal(t, "a", file.ConfigurationProperties[0].Key.Name)
}

// TestPubSubTopOptionErrors: what OPC 10000-14 §6.2.5.4 Table 40 excludes,
// properties without a key, and a server without PubSub.
func TestPubSubTopOptionErrors(t *testing.T) {
	t.Parallel()
	noMode := defaultSKS("urn:sks", ua.ApplicationTypeServer)
	noMode.SecurityMode = ua.MessageSecurityModeSign
	for name, opt := range map[string]server.Option{
		"nil":             server.WithPubSubDefaultSecurityKeyServices(nil),
		"no Server":       server.WithPubSubDefaultSecurityKeyServices(&ua.EndpointDescription{}),
		"no URI":          server.WithPubSubDefaultSecurityKeyServices(defaultSKS("", ua.ApplicationTypeServer)),
		"type":            server.WithPubSubDefaultSecurityKeyServices(defaultSKS("urn:sks", ua.ApplicationTypeClientAndServer)),
		"mode":            server.WithPubSubDefaultSecurityKeyServices(noMode),
		"nil pair":        server.WithPubSubConfigurationProperties(nil),
		"nil key":         server.WithPubSubConfigurationProperties(&ua.KeyValuePair{}),
		"empty key":       server.WithPubSubConfigurationProperties(kvPair("", 1.0)),
		"without PubSub":  server.WithPubSubConfigurationProperties(kvPair("a", 1.0)),
		"without PubSub2": server.WithPubSubDefaultSecurityKeyServices(defaultSKS("urn:sks", ua.ApplicationTypeServer)),
	} {
		opts := []server.Option{server.EndPoint("localhost", 0), opt}
		if !strings.HasPrefix(name, "without") {
			opts = append(opts, server.WithPubSub(nil))
		}
		_, err := server.New(opts...)
		require.ErrorContains(t, err, "server: WithPubSub", name)
	}
}

// TestPubSubConfigurationKeyServices: CloseAndUpdate refuses
// SecurityKeyServices that are not those of OPC 10000-14 §6.2.5.4 Table 40, at
// the top level and of groups and DataSetReaders, and takes those the
// configuration has.
func TestPubSubConfigurationKeyServices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := startCfgSKS(t, newKeyService(t), pubsubsec.KeyPusherConfig{})
	url := pubsubUDPURL(t)
	// Set by the application, whose configuration is not checked.
	noMode := func() []*ua.EndpointDescription {
		ep := defaultSKS("urn:sks", ua.ApplicationTypeServer)
		ep.SecurityMode = ua.MessageSecurityModeNone
		return []*ua.EndpointDescription{ep}
	}
	conn := func() *ua.PubSubConnectionDataType {
		rd := pubsub.DataSetReader("rd", uint16(1), 1, 1, pubsub.MetaData("ds"))
		wg, rg := pubsub.WriterGroup("wg", 1, time.Second), pubsub.ReaderGroup("rg", rd)
		wg.SecurityKeyServices, rg.SecurityKeyServices, rd.SecurityKeyServices = noMode(), noMode(), noMode()
		return pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(pubsub.UDPConnection("c", url, uint16(1)), wg), rg)
	}
	_, err := s.srv.PubSub().AddConnection(conn())
	require.NoError(t, err)
	r := s.remote(t, signAndEncrypt, "alice")
	all := []*ua.PubSubConfigurationRefDataType{remote.Ref(refModify, refWG, 0, 0, 0), remote.Ref(refModify, refRG, 0, 0, 0), remote.Ref(refModify, refReader, 0, 0, 0)}
	results := func(file *ua.PubSubConfiguration2DataType, ops ...*ua.PubSubConfigurationRefDataType) []ua.StatusCode {
		t.Helper()
		return updateResult(t, r, file, false, ops...).Results
	}
	file := func(c *ua.PubSubConnectionDataType) *ua.PubSubConfiguration2DataType {
		return &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}}
	}
	ok, bad := ua.StatusOK, ua.StatusBadConfigurationError
	require.Equal(t, []ua.StatusCode{ok, ok, ok}, results(file(conn()), all...), "as they are")

	for name, ep := range map[string]*ua.EndpointDescription{
		"no URI": defaultSKS("", ua.ApplicationTypeClient),
		"type":   defaultSKS("urn:sks", ua.ApplicationTypeDiscoveryServer),
		"mode":   {Server: &ua.ApplicationDescription{ApplicationURI: "urn:new"}, SecurityMode: ua.MessageSecurityModeSign},
	} {
		c := conn()
		eps := []*ua.EndpointDescription{defaultSKS("urn:sks", ua.ApplicationTypeServer), ep}
		wg, rg := c.WriterGroups[0], c.ReaderGroups[0]
		wg.SecurityKeyServices, rg.SecurityKeyServices, rg.DataSetReaders[0].SecurityKeyServices = eps, eps, eps
		require.Equal(t, []ua.StatusCode{bad, bad, bad}, results(file(c), all...), name)
		// An ElementAdd is checked too; nothing of an ElementMatch is used.
		wg.Name, wg.WriterGroupID = "wg2", 2
		require.Equal(t, []ua.StatusCode{bad, ua.StatusBadNoMatch}, results(file(c), remote.Ref(refAdd, refWG, 0, 0, 0), remote.Ref(refMatch, refRG, 0, 0, 0)), name)

		top := file(conn())
		top.DefaultSecurityKeyServices = eps
		_, err := r.UpdateConfiguration(ctx, top, []*ua.PubSubConfigurationRefDataType{remote.Ref(refRemove, refWG, 0, 0, 0)}, false)
		require.ErrorIs(t, err, bad, name)
		require.Empty(t, s.srv.PubSubDefaultSecurityKeyServices(), name)
		require.Len(t, s.srv.PubSub().Configuration().Connections[0].WriterGroups, 1, "nothing is applied")
	}
	c := conn()
	c.WriterGroups[0].SecurityKeyServices = []*ua.EndpointDescription{defaultSKS("urn:sks", ua.ApplicationTypeServer)}
	require.Equal(t, []ua.StatusCode{ok}, results(file(c), all[0]))
	require.Equal(t, signAndEncrypt, s.srv.PubSub().Configuration().Connections[0].WriterGroups[0].SecurityKeyServices[0].SecurityMode)
	// What has others is removed as before.
	require.Equal(t, []ua.StatusCode{ok}, results(file(conn()), remote.Ref(refRemove, refRG, 0, 0, 0)))
}
