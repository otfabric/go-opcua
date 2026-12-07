// SPDX-License-Identifier: MIT

package gdsserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/leakcheck"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func TestMain(m *testing.M) { leakcheck.Main(m) }

// Users of the test server and the roles they get.
const (
	userDiscoveryAdmin = "dadmin"
	userCAAdmin        = "caadmin"
	userSecurityAdmin  = "secadmin"
	userPlain          = "user"
	password           = "pw"
)

var p256Type = ua.NewNumericNodeID(0, id.EccNistP256ApplicationCertificateType)

// env is a GDS on a server with ECC endpoints.
type env struct {
	t     *testing.T
	srv   *server.Server
	gds   *GDS
	url   string
	store *MemoryStore
	cfg   Config
	opts  []server.Option // more options of the server
}

func pkiOf(t *testing.T) *testpki.PKI {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	return p
}

// newEnv starts a GDS whose application group issues NIST P-256
// certificates (cheap keys) unless cfg sets other types.
func newEnv(t *testing.T, cfg Config, opts ...server.Option) *env {
	t.Helper()
	if cfg.CertificateTypes == nil {
		cfg.CertificateTypes = []*ua.NodeID{p256Type}
	}
	if cfg.Store == nil {
		cfg.Store = NewMemoryStore()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	e := &env{t: t, cfg: cfg, opts: opts}
	e.store, _ = cfg.Store.(*MemoryStore)
	e.start()
	return e
}

func (e *env) start() {
	t := e.t
	t.Helper()
	ecc := pkiOf(t).ECC
	var g atomic.Pointer[GDS]
	srv, err := server.New(append([]server.Option{
		// The clients all connect from 127.0.0.1, one source: the share of a
		// source has tests of its own in server/.
		server.WithMaxSessionsPerSource(99), server.WithMaxConnectionsPerSource(999),
		server.EndPoint("localhost", 0),
		server.ApplicationIdentity(ecc.Server[testpki.CurveP256].Cert, ecc.Server[testpki.CurveP256].Key),
		server.InsecureNoSecurity(),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		// The tests log in with user names over None too, to show that
		// the GDS refuses its administrators there.
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(user, pass string) error {
			if pass != password {
				return ua.StatusBadUserAccessDenied
			}
			return nil
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			u, ok := tok.(*ua.UserNameIdentityToken)
			if !ok {
				return server.DefaultRoleMapper(tok)
			}
			roles := []*ua.NodeID{ua.RoleAuthenticatedUser.NodeID()}
			switch u.UserName {
			case userDiscoveryAdmin:
				roles = append(roles, g.Load().DiscoveryAdminRole())
			case userCAAdmin:
				roles = append(roles, g.Load().CertificateAuthorityAdminRole())
			case userSecurityAdmin:
				roles = append(roles, ua.RoleSecurityAdmin.NodeID())
			}
			return roles
		}),
	}, e.opts...)...)
	require.NoError(t, err)
	gd, err := Attach(srv, e.cfg)
	require.NoError(t, err)
	g.Store(gd)
	e.trust(srv, gd)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	e.srv, e.gds = srv, gd
	e.url = fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
}

// trust gives srv, the server that hosts g, the trust list an administrator
// configures for client applications: the CAs of the GDS with their revocation
// lists, which the applications it issued certificates to chain to, and the
// self-signed client certificates of the test PKI, as approved applications
// that enroll for the first time. A server trusts no client application
// certificate without a trust list (OPC 10000-4 §6.1.3). The revocation lists
// are those of now: the GDS itself refuses a revoked certificate of the
// application (isSelf).
func (e *env) trust(srv *server.Server, g *GDS) {
	e.t.Helper()
	require.NoError(e.t, srv.SetClientTrustList(hostTrustList(e.t, g)))
}

// hostTrustList is the trust list of the server that hosts g (env.trust).
func hostTrustList(t *testing.T, g *GDS) *ua.TrustListDataType {
	t.Helper()
	tl := g.TrustList()
	certs, crls := pkiOf(t).ClientTrust()
	add := func(dst *[][]byte, src [][]byte) {
		for _, x := range src {
			if !slices.ContainsFunc(*dst, func(y []byte) bool { return bytes.Equal(x, y) }) {
				*dst = append(*dst, x)
			}
		}
	}
	add(&tl.TrustedCertificates, certs)
	add(&tl.TrustedCrls, crls)
	return tl
}

// restart replaces the server by a new one with the same Store.
func (e *env) restart() {
	e.t.Helper()
	e.gds.Close()
	require.NoError(e.t, e.srv.Close())
	e.start()
}

// dialOpts are the options of a client.
type dialOpts struct {
	mode ua.MessageSecurityMode
	user string // "" for anonymous
	cert []byte
	key  crypto.Signer
}

func (e *env) dial(o dialOpts) *opcua.Client {
	e.t.Helper()
	c, err := e.tryDial(o)
	require.NoError(e.t, err)
	return c
}

func (e *env) tryDial(o dialOpts) (*opcua.Client, error) {
	t := e.t
	t.Helper()
	ecc := pkiOf(t).ECC
	if o.mode == 0 {
		o.mode = ua.MessageSecurityModeSignAndEncrypt
	}
	tok := ua.UserTokenTypeAnonymous
	if o.user != "" {
		tok = ua.UserTokenTypeUserName
	}
	opts := []opcua.Option{
		opcua.DialTimeout(30 * time.Second),
		opcua.RequestTimeout(30 * time.Second),
		opcua.AutoReconnect(false),
	}
	if o.mode == ua.MessageSecurityModeNone {
		opts = append(opts, opcua.InsecureNoSecurity())
		if o.user != "" {
			opts = append(opts, opcua.AuthUsername(o.user, password))
		} else {
			opts = append(opts, opcua.AuthAnonymous())
		}
	} else {
		ep := e.endpoint(o.mode)
		cert, key := ecc.Client[testpki.CurveP256].Cert, ecc.Client[testpki.CurveP256].Key
		if o.cert != nil {
			cert, key = o.cert, o.key
		}
		opts = append(opts,
			opcua.SecurityFromEndpoint(ep, tok),
			opcua.Certificate(cert),
			opcua.TrustedCertificates(ecc.Server[testpki.CurveP256].X509),
		)
		opts = append(opts, opcua.PrivateKeySigner(key))
		if o.user != "" {
			opts = append(opts, opcua.AuthUsername(o.user, password))
		}
	}
	c, err := opcua.NewClient(e.url, append([]opcua.Option{opcua.InsecureNoSecurity()}, opts...)...)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		_ = c.Close(context.Background())
		return nil, err
	}
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c, nil
}

func (e *env) endpoint(mode ua.MessageSecurityMode) *ua.EndpointDescription {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, e.url)
	require.NoError(e.t, err)
	for _, ep := range eps {
		if ep.SecurityPolicyURI == ua.SecurityPolicyURIECCNistP256 && ep.SecurityMode == mode {
			return ep
		}
	}
	e.t.Fatalf("no endpoint %v", mode)
	return nil
}

// pull returns a PullClient over a new client.
func (e *env) pull(o dialOpts) *gds.PullClient { return gds.NewPullClient(e.dial(o)) }

func (e *env) admin() *gds.PullClient     { return e.pull(dialOpts{user: userDiscoveryAdmin}) }
func (e *env) caAdmin() *gds.PullClient   { return e.pull(dialOpts{user: userCAAdmin}) }
func (e *env) anonymous() *gds.PullClient { return e.pull(dialOpts{}) }

// record returns the record of a server application.
func record(uri string, urls ...string) *gds.ApplicationRecord {
	if len(urls) == 0 {
		urls = []string{"opc.tcp://localhost:4840"}
	}
	return &gds.ApplicationRecord{
		ApplicationURI:   uri,
		ApplicationType:  ua.ApplicationTypeServer,
		ApplicationNames: []*ua.LocalizedText{ua.NewLocalizedText("App " + uri)},
		ProductURI:       "urn:otfabric:product",
		DiscoveryURLs:    urls,
	}
}

// clientRecord is the record of the test client application.
func clientRecord() *gds.ApplicationRecord {
	r := record(testpki.ClientAppURI)
	r.ApplicationType = ua.ApplicationTypeClient
	r.DiscoveryURLs = nil
	return r
}

// approve approves a request that waits, as the CertificateAuthority does
// (GDS.ApproveRequest): Config.AutoApprove holds every request that no
// certificate of the application authorizes, its first one too.
func (e *env) approve(reqID *ua.NodeID) {
	e.t.Helper()
	rid := e.gds.RequestID(reqID)
	for _, r := range e.gds.Requests() {
		if r.ID == rid && r.State == RequestPending {
			require.NoError(e.t, e.gds.ApproveRequest(context.Background(), rid, true))
		}
	}
}

// pending returns the open request with the RequestId (GDS.Requests).
func (e *env) pending(reqID *ua.NodeID) *PendingRequest {
	e.t.Helper()
	rid := e.gds.RequestID(reqID)
	for _, r := range e.gds.Requests() {
		if r.ID == rid {
			return r
		}
	}
	e.t.Fatalf("no request %s", rid)
	return nil
}

// selfAdminAll accepts every certificate with the URI of the record.
func selfAdminAll(*gds.ApplicationRecord, *x509.Certificate) bool { return true }

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cleanup.Register(t, cancel)
	return ctx
}

// clock is a Config.Now that tests move forward.
type clock struct{ offset atomic.Int64 }

func (c *clock) now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *clock) advance(d time.Duration) { c.offset.Add(int64(d)) }
