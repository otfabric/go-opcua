// SPDX-License-Identifier: MIT

package gds_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/gds/gdsmethod"
	"github.com/otfabric/go-opcua/gds/gdsserver"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// wireSecret is in every secret argument of the calls of secretCalls.
const wireSecret = "SECRET-ON-THE-WIRE"

// encServer is a GDS with push management, KeyCredentials and all transports.
type encServer struct {
	t    *testing.T
	ns   uint16
	urls map[string]string // by TransportProfileURI
	srv  *server.Server
	// cred is a KeyCredential Object.
	cred *ua.NodeID

	mu   sync.Mutex
	seen map[string]int // the calls the server got
}

// secretMethods are the Methods that need an encrypted channel with their Object
// and Method; ns is the index of the GDS namespace.
func (e *encServer) secretMethods() map[string][2]*ua.NodeID {
	dir := func(m uint32) [2]*ua.NodeID {
		return [2]*ua.NodeID{ua.NewNumericNodeID(e.ns, gdsid.Directory), ua.NewNumericNodeID(e.ns, m)}
	}
	std := func(o *ua.NodeID, m uint32) [2]*ua.NodeID { return [2]*ua.NodeID{o, ua.NewNumericNodeID(0, m)} }
	return map[string][2]*ua.NodeID{
		"StartSigningRequest":    dir(gdsid.DirectoryStartSigningRequest),
		"StartNewKeyPairRequest": dir(gdsid.DirectoryStartNewKeyPairRequest),
		"FinishRequest":          dir(gdsid.DirectoryFinishRequest),
		"UpdateCertificate":      std(gds.ServerConfiguration, id.ServerConfigurationUpdateCertificate),
		"CreateSigningRequest":   std(gds.ServerConfiguration, id.ServerConfigurationCreateSigningRequest),
		"CreateCredential":       std(gds.KeyCredentialConfiguration, id.KeyCredentialConfigurationCreateCredential),
		"GetEncryptingKey":       std(e.cred, id.KeyCredentialConfigurationTypeGetEncryptingKey),
		"UpdateCredential":       std(e.cred, id.KeyCredentialConfigurationTypeUpdateCredential),
		"DeleteCredential":       std(e.cred, id.KeyCredentialConfigurationTypeDeleteCredential),
	}
}

// noArguments are input arguments for the Methods of secretMethods.
func noArguments(name string) []*ua.Variant {
	switch name {
	case "StartSigningRequest":
		return (&gdsmethod.CertificateDirectoryTypeStartSigningRequestInput{CertificateRequest: []byte{}}).Pack()
	case "StartNewKeyPairRequest":
		return (&gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequestInput{DomainNames: []string{}}).Pack()
	case "FinishRequest":
		return (&gdsmethod.CertificateDirectoryTypeFinishRequestInput{}).Pack()
	case "UpdateCertificate":
		return (&uamethod.ServerConfigurationTypeUpdateCertificateInput{Certificate: []byte{}, IssuerCertificates: [][]byte{}, PrivateKey: []byte{}}).Pack()
	case "CreateSigningRequest":
		return (&uamethod.ServerConfigurationTypeCreateSigningRequestInput{Nonce: []byte{}}).Pack()
	case "CreateCredential":
		return (&uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialInput{EndpointURLs: []string{}}).Pack()
	case "GetEncryptingKey":
		return (&uamethod.KeyCredentialConfigurationTypeGetEncryptingKeyInput{}).Pack()
	case "UpdateCredential":
		return (&uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput{CredentialSecret: []byte{}}).Pack()
	}
	return nil
}

// newEncServer starts a server whose sessions have every role. One that is not
// strict has no checks in its Methods, and counts the calls that it gets over any
// channel, those that the Call service refuses included.
func newEncServer(t *testing.T, strict bool) *encServer {
	t.Helper()
	p := pki(t)
	var g atomic.Pointer[gdsserver.GDS]
	opts := []server.Option{
		server.EndPoint("localhost", 0),
		server.WebSocketEndPoint("localhost", 0),
		server.HTTPSEndPoint("localhost", 0),
		server.EnableUAJSON(),
		server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity("Aes128_Sha256_RsaOaep", ua.MessageSecurityModeSign),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID {
			return []*ua.NodeID{ua.RoleSecurityAdmin.NodeID(), ua.RoleConfigureAdmin.NodeID(), g.Load().DiscoveryAdminRole(), g.Load().CertificateAuthorityAdminRole()}
		}),
		server.WithPubSub(nil),
		server.WithPushManagement(server.PushManagement{TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}}}),
	}
	if strict {
		opts = append(opts, server.WithManagedKeyCredentials(func(context.Context, []server.KeyCredential) error { return nil }))
	}
	srv, err := server.New(opts...)
	require.NoError(t, err)
	gd, err := gdsserver.Attach(srv, gdsserver.Config{CertificateTypes: []*ua.NodeID{gds.EccNistP256ApplicationCertificateType}, AutoApprove: true, Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	g.Store(gd)
	e := &encServer{t: t, ns: gd.Namespace(), srv: srv, urls: map[string]string{}, seen: map[string]int{}, cred: gds.KeyCredentialConfiguration}
	if !strict {
		for name, m := range e.secretMethods() {
			got := func() {
				e.mu.Lock()
				defer e.mu.Unlock()
				e.seen[name]++
			}
			srv.RegisterMethod(m[0], m[1], func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				got()
				return nil, ua.StatusBadNotSupported
			})
			srv.ObserveRefusedCalls(m[0], m[1], func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant, ua.StatusCode) { got() })
		}
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	for _, u := range srv.URLs() {
		e.urls[ua.TransportProfileForURL(u)] = u
	}
	return e
}

func (e *encServer) calls() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]int{}
	for k, v := range e.seen {
		out[k] = v
	}
	return out
}

// channel is a channel to the server.
type channel struct {
	profile, policy string
	mode            ua.MessageSecurityMode
}

func (c channel) String() string {
	return fmt.Sprintf("%s %s %v", c.profile[strings.LastIndex(c.profile, "/")+1:], c.policy[strings.Index(c.policy, "#")+1:], c.mode)
}

var (
	encrypted = []channel{
		{ua.TransportProfileUATCP, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt},
		{ua.TransportProfileWSS, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt},
		{ua.TransportProfileHTTPS, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign},
	}
	notEncrypted = []channel{
		{ua.TransportProfileUATCP, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
		{ua.TransportProfileUATCP, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign},
		// TLS of opc.wss does not count: the mode tells what protects the messages.
		{ua.TransportProfileWSS, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
		{ua.TransportProfileWSS, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign},
		{ua.TransportProfileHTTPS, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
		{ua.TransportProfileHTTPSJSON, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
		{ua.TransportProfileWSSJSON, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
	}
)

// connect opens a session over the channel through a proxy, and returns it with
// what the client has sent.
func (e *encServer) connect(ch channel) (*opcua.Client, func() []byte) {
	t := e.t
	t.Helper()
	p := pki(t)
	raw := e.urls[ch.profile]
	switch ch.profile {
	case ua.TransportProfileHTTPSJSON:
		raw = e.urls[ua.TransportProfileHTTPS]
	case ua.TransportProfileWSSJSON:
		raw = e.urls[ua.TransportProfileWSS]
	}
	u, err := url.Parse(raw)
	require.NoError(t, err)
	proxy := testutil.NewChaosProxy(t, u.Host, 1)
	var mu sync.Mutex
	var sent []byte
	proxy.SetMangle(testutil.ClientToServer, func(b []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, b...)
		return b
	})
	u.Host = fmt.Sprintf("localhost:%d", proxy.Port())
	opts := []opcua.Option{
		opcua.TransportProfile(ch.profile), opcua.AutoReconnect(false), opcua.AuthAnonymous(),
		opcua.SecurityPolicy(ch.policy), opcua.SecurityMode(ch.mode),
	}
	if ch.mode != ua.MessageSecurityModeNone {
		opts = append(opts, opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.RemoteCertificate(p.ServerCert), opcua.InsecureSkipVerify())
	}
	return testutil.NewTransportTestClient(t, u.String(), opts...), func() []byte {
		mu.Lock()
		defer mu.Unlock()
		return bytes.Clone(sent)
	}
}

// secretCalls calls every Method that needs an encrypted channel, with and
// without secrets.
func (e *encServer) secretCalls(ctx context.Context, c *opcua.Client) map[string]error {
	pc, g := gds.NewPullClient(c), gds.New(c)
	app, req := ua.NewGUIDNodeID(e.ns, "00000000-0000-0000-0000-000000000001"), ua.NewGUIDNodeID(e.ns, "00000000-0000-0000-0000-000000000002")
	errs := map[string]error{}
	_, errs["StartSigningRequest"] = pc.StartSigningRequest(ctx, app, nil, nil, []byte(wireSecret))
	_, errs["StartNewKeyPairRequest, no password"] = pc.StartNewKeyPairRequest(ctx, app, nil)
	_, errs["StartNewKeyPairRequest"] = pc.StartNewKeyPairRequest(ctx, app, &gds.NewKeyPairRequest{PrivateKeyFormat: gds.PrivateKeyFormatPFX, PrivateKeyPassword: wireSecret})
	_, errs["FinishRequest"] = pc.FinishRequest(ctx, app, req)
	_, errs["WaitForCertificate"] = pc.WaitForCertificate(ctx, app, req, 0)
	_, errs["UpdateCertificate, no key"] = g.UpdateCertificate(ctx, &gds.CertificateUpdate{Certificate: []byte{1}})
	_, errs["UpdateCertificate"] = g.UpdateCertificate(ctx, &gds.CertificateUpdate{Certificate: []byte{1}, PrivateKeyFormat: gds.PrivateKeyFormatPEM, PrivateKey: []byte(wireSecret)})
	_, errs["CreateSigningRequest"] = g.CreateSigningRequest(ctx, &gds.SigningRequest{RegeneratePrivateKey: true, Nonce: []byte(wireSecret + wireSecret)})
	_, errs["CreateKeyCredential"] = g.CreateKeyCredential(ctx, "c", "urn:r", pubsub.ProfileMQTTUserName, []string{"mqtts://broker"})
	_, errs["GetEncryptingKey"] = g.GetEncryptingKey(ctx, e.cred, "u", "")
	errs["UpdateKeyCredential"] = g.UpdateKeyCredential(ctx, e.cred, &gds.KeyCredentialUpdate{CredentialID: "u", Secret: []byte(wireSecret)})
	errs["UpdateKeyCredential, encrypted"] = g.UpdateKeyCredential(ctx, e.cred, &gds.KeyCredentialUpdate{CredentialID: "u", Secret: []byte(wireSecret), Encrypt: true})
	errs["DeleteKeyCredential"] = g.DeleteKeyCredential(ctx, e.cred)
	return errs
}

// TestEncryptedChannel: the Methods that "shall be called from an encrypted
// SecureChannel" (OPC 10000-12 §7.9.3 to §7.9.5, §7.10.5, §7.10.10, §8.6.3, §8.6.6
// to §8.6.8) are not called on another one, also if the server would take them:
// nothing of the call is sent. Enroll does not register an application then.
func TestEncryptedChannel(t *testing.T) {
	t.Parallel()
	e := newEncServer(t, false)
	ctx := ctxOf(t)
	for _, ch := range notEncrypted {
		c, sent := e.connect(ch)
		before := len(sent())
		for name, err := range e.secretCalls(ctx, c) {
			require.ErrorIs(t, err, gds.ErrNotEncrypted, "%s: %s", ch, name)
			require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient, "%s: %s", ch, name)
			var ge *gds.Error
			require.NotErrorAs(t, err, &ge, "%s: %s: an answer of the server", ch, name)
		}
		_, err := gds.NewPullClient(c).Enroll(ctx, &gds.EnrollRequest{Record: serverRecord("urn:enroll")})
		require.ErrorIs(t, err, gds.ErrNotEncrypted, ch)
		require.Empty(t, e.calls(), ch)
		require.NotContains(t, string(sent()[before:]), wireSecret, ch)
		// No request at all was sent for them: the first one that the client
		// sends is the lookup of the namespace.
		if ch.profile == ua.TransportProfileUATCP {
			require.NotContains(t, sent(), []byte{1, 0, 0xC8, 2}, "%s: a CallRequest", ch)
		}
		found, err := gds.NewPullClient(c).FindApplications(ctx, "urn:enroll")
		require.NoError(t, err, "%s: a Method that needs no encrypted channel", ch)
		require.Empty(t, found, ch)

		// The control: a call the client does not refuse is sent, and read on
		// the way where TLS does not encrypt it.
		in := gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequestInput{DomainNames: []string{}, PrivateKeyPassword: wireSecret}
		m := e.secretMethods()["StartNewKeyPairRequest"]
		res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: m[0], MethodID: m[1], InputArguments: in.Pack()})
		require.NoError(t, err, ch)
		require.NotEqual(t, ua.StatusOK, res.StatusCode, ch)
		require.Equal(t, map[string]int{"StartNewKeyPairRequest": 1}, e.calls(), ch)
		require.Equal(t, ch.profile == ua.TransportProfileUATCP, bytes.Contains(sent(), []byte(wireSecret)), ch)
		e.mu.Lock()
		clear(e.seen)
		e.mu.Unlock()
	}
	for _, ch := range encrypted {
		c, sent := e.connect(ch)
		for name, err := range e.secretCalls(ctx, c) {
			require.ErrorIs(t, err, ua.StatusBadNotSupported, "%s: %s", ch, name)
		}
		require.Len(t, e.calls(), 9, ch)
		require.NotContains(t, string(sent()), wireSecret, ch)
		e.mu.Lock()
		clear(e.seen)
		e.mu.Unlock()
	}
}

// TestEncryptedChannel_server: the server of this module refuses the same Methods
// on the same channels, whoever calls them.
func TestEncryptedChannel_server(t *testing.T) {
	t.Parallel()
	e := newEncServer(t, true)
	ctx := ctxOf(t)
	admin, _ := e.connect(encrypted[0])
	var err error
	e.cred, err = gds.New(admin).CreateKeyCredential(ctx, "c", "urn:r", pubsub.ProfileMQTTUserName, []string{"mqtts://broker"})
	require.NoError(t, err)
	for _, ch := range append([]channel{{ua.TransportProfileHTTPS, ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.MessageSecurityModeSign}}, notEncrypted...) {
		c, _ := e.connect(ch)
		for name, m := range e.secretMethods() {
			res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: m[0], MethodID: m[1], InputArguments: noArguments(name)})
			require.NoError(t, err, "%s: %s", ch, name)
			require.Equal(t, ua.StatusBadSecurityModeInsufficient, res.StatusCode, "%s: %s", ch, name)
		}
	}
	for _, ch := range encrypted {
		c, _ := e.connect(ch)
		for name, m := range e.secretMethods() {
			if name == "DeleteCredential" {
				continue
			}
			res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: m[0], MethodID: m[1], InputArguments: noArguments(name)})
			require.NoError(t, err, "%s: %s", ch, name)
			require.NotEqual(t, ua.StatusBadSecurityModeInsufficient, res.StatusCode, "%s: %s", ch, name)
		}
	}
	// A policy that the server has SignAndEncrypt for is its own matter: the
	// client cannot tell, and TLS encrypts what it sends.
	c, sent := e.connect(channel{ua.TransportProfileHTTPS, ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.MessageSecurityModeSign})
	_, err = gds.NewPullClient(c).StartNewKeyPairRequest(ctx, ua.NewGUIDNodeID(e.ns, "00000000-0000-0000-0000-000000000001"), &gds.NewKeyPairRequest{PrivateKeyPassword: wireSecret})
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
	require.NotErrorIs(t, err, gds.ErrNotEncrypted)
	require.NotContains(t, string(sent()), wireSecret)
}

// TestEncryptedChannel_closed: without a channel there is nothing to check.
func TestEncryptedChannel_closed(t *testing.T) {
	t.Parallel()
	c, err := opcua.NewClient("opc.tcp://localhost:4840", opcua.InsecureNoSecurity())
	require.NoError(t, err)
	_, err = gds.New(c).UpdateCertificate(context.Background(), &gds.CertificateUpdate{})
	require.ErrorIs(t, err, ua.StatusBadServerNotConnected)
}
