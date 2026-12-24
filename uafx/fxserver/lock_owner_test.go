// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// The owners of the Locks of ControlGroups, client applications: a client
// is its ApplicationUri only where the server validated its certificate for
// it (server.Session.ClientTrusted); otherwise it is its session. OPC
// 10000-100 §7.6 and §7.7 let only "the same Application which initiated
// the lock" renew and exit it, and on SecurityPolicy None the server cannot
// tell that two sessions are the same Application.

const ownerURI = "urn:go-opcua:test:owner"

// ownerFX is a server with ControlGroups, the Anonymous and the user name
// tokens on SecurityPolicy None, and a Basic256Sha256 SignAndEncrypt
// endpoint. Its RoleMapper grants ConnectionAdmin to the user cm only.
type ownerFX struct {
	*fx
	url string
}

// newOwnerFX starts an ownerFX. untrusted makes the server accept every
// client certificate with WithInsecureAcceptUntrustedClientCertificates;
// else it trusts those of testpki.
func newOwnerFX(t *testing.T, untrusted bool, opts fxserver.ConnectionOptions) *ownerFX {
	t.Helper()
	var admin atomic.Pointer[ua.NodeID]
	srvOpts := []server.Option{
		server.WithPubSub(nil),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(u, p string) error {
			if (u == "cm" && p == "cm-pw") || (u == "bob" && p == "bob-pw") {
				return nil
			}
			return ua.StatusBadUserAccessDenied
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := server.DefaultRoleMapper(tok)
			if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "cm" {
				roles = append(roles, admin.Load(), ua.RoleConfigureAdmin.NodeID())
			}
			return roles
		}),
	}
	if untrusted {
		cert, key, err := testpki.SelfSigned("test server", appURI)
		require.NoError(t, err)
		srvOpts = append(srvOpts, server.Certificate(cert), server.PrivateKey(key),
			server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
			server.WithInsecureAcceptUntrustedClientCertificates())
	} else {
		srvOpts = append(srvOpts, testutil.EncryptedAs(appURI))
	}
	srv := newServer(t, srvOpts...)
	ns, idx, err := fxtest.PrepareControlGroups(srv)
	require.NoError(t, err)
	admin.Store(ns.ConnectionAdmin())
	ok := func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	}
	f := &fx{srv: srv, ns: ns, test: idx, udp: fmt.Sprintf("opc.udp://127.0.0.1:%d", testport.UDP(t))}
	srv.RegisterMethod(f.id(axisID), f.id(homeID), ok)
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	f.conns, err = fxserver.EnableConnections(srv, ns, opts)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = f.conns.Close() })
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return &ownerFX{fx: f, url: fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())}
}

// asUser are the client options of the user u, or none for "".
func asUser(u string) []opcua.Option {
	if u == "" {
		return nil
	}
	return []opcua.Option{opcua.AuthUsername(u, u+"-pw")}
}

// connect connects a client with opts and closes it at the end of the test.
func (f *ownerFX) connect(t *testing.T, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient(f.url, append(opts, opcua.AutoReconnect(false))...)
	require.NoError(t, err)
	require.NoError(t, c.Connect(context.Background()))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

// none connects a client with the ApplicationUri uri on SecurityPolicy
// None, as the user u.
func (f *ownerFX) none(t *testing.T, uri, u string) *opcua.Client {
	t.Helper()
	opts := []opcua.Option{opcua.InsecureNoSecurity(), opcua.ApplicationURI(uri)}
	if u != "" {
		opts = append(opts, opcua.AuthUsername(u, u+"-pw"), opcua.AuthPolicyID("username_none"))
	}
	return f.connect(t, opts...)
}

// secured connects a client with the certificate cert, whose ApplicationUri
// it sends, on Basic256Sha256 SignAndEncrypt, as the user u.
func (f *ownerFX) secured(t *testing.T, cert []byte, key *rsa.PrivateKey, u string) *opcua.Client {
	t.Helper()
	eps, err := opcua.GetEndpoints(context.Background(), f.url)
	require.NoError(t, err)
	ep, err := opcua.SelectEndpoint(eps, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt, cert)
	require.NoError(t, err)
	srvCert, err := x509.ParseCertificate(ep.ServerCertificate)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(cert)
	require.NoError(t, err)
	require.Len(t, leaf.URIs, 1)
	token := ua.UserTokenTypeAnonymous
	if u != "" {
		token = ua.UserTokenTypeUserName
	}
	return f.connect(t, append(asUser(u), opcua.SecurityFromEndpoint(ep, token), opcua.Certificate(cert), opcua.PrivateKey(key),
		opcua.TrustedCertificates(srvCert), opcua.ApplicationURI(leaf.URIs[0].String()))...)
}

// refusedAsOwner checks that c is not the owner of the Locks of Control,
// which its controller holds: no write or call of ListToRestrict, no
// RenewLock or ExitLock, no InitLock of the controlled group, no release.
func (f *ownerFX) refusedAsOwner(t *testing.T, c *opcua.Client, what string) {
	t.Helper()
	block, restrict := uint32(controlID+blockLock), uint32(controlID+restrictLock)
	assert.Equal(t, ua.StatusBadLocked, f.writeValue(t, c, gainID, 7.0), "%s: Write of a ListToRestrict item", what)
	res, err := c.Call(context.Background(), &ua.CallMethodRequest{ObjectID: f.id(axisID), MethodID: f.id(homeID)})
	require.NoError(t, err)
	assert.Equal(t, ua.StatusBadLocked, res.StatusCode, "%s: Call of a ListToRestrict Method", what)
	for _, l := range []uint32{block, restrict} {
		for _, m := range []uint32{lockRenew, lockExit} {
			_, sc := f.call(t, c, l, l+m)
			assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "%s: Lock %d Method %d", what, l, m)
		}
	}
	locked, _, _ := f.lockProps(t, block)
	assert.True(t, locked, "%s: ListToBlock still locked", what)
	assert.Equal(t, ua.StatusBadLocked, f.writeValue(t, c, tableID, []float64{7}), what)
}

// TestLockOwnerSessionOnNone: on SecurityPolicy None a client that controls a
// ControlGroup is its session. Another session that sends the same
// ApplicationUri, anonymous or as another user, is not the owner; the owner's
// session is. When the owner's session ends its Locks go (OPC 10000-100
// §7.2) and the control stays (Part 81 §6.5.2) with no session as the
// controller: a ConnectionAdmin's ReleaseControl ends it.
func TestLockOwnerSessionOnNone(t *testing.T) {
	t.Parallel()
	f := newOwnerFX(t, false, fxserver.ConnectionOptions{})
	cm := f.none(t, ownerURI, "cm")
	f.c = cm
	block := uint32(controlID + blockLock)
	require.Equal(t, int32(0), f.lockStatus(t, cm, controlID, controlID+establishCtl, ""))
	_, client, _ := f.lockProps(t, block)
	require.Equal(t, ownerURI, client)

	anon := f.none(t, ownerURI, "")
	bob := f.none(t, ownerURI, "bob")
	f.refusedAsOwner(t, anon, "anonymous")
	f.refusedAsOwner(t, bob, "bob")

	// The owner's session is the owner.
	assert.Equal(t, ua.StatusOK, f.writeValue(t, cm, gainID, 2.0))
	res, err := cm.Call(context.Background(), &ua.CallMethodRequest{ObjectID: f.id(axisID), MethodID: f.id(homeID)})
	require.NoError(t, err)
	assert.Equal(t, ua.StatusOK, res.StatusCode)
	assert.Equal(t, int32(0), f.lockStatus(t, cm, block, block+lockRenew))
	assert.Equal(t, int32(0), f.lockStatus(t, cm, block, block+lockExit))
	for _, c := range []*opcua.Client{anon, bob} {
		_, sc := f.call(t, c, block, block+lockInit, "")
		assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "InitLock of the controlled group")
	}
	assert.Equal(t, int32(0), f.lockStatus(t, cm, block, block+lockInit, ""))

	// Another session of the ConnectionAdmin with the same ApplicationUri
	// is not the controller either.
	cm2 := f.none(t, ownerURI, "cm")
	_, sc := f.call(t, cm2, controlID, controlID+releaseCtl)
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc)

	// The owner's session ends: its Locks go, the control stays.
	require.NoError(t, cm.Close(context.Background()))
	require.Eventually(t, func() bool {
		locked, _, _ := f.lockProps(t, block)
		return !locked
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, true, f.value(t, controlID+isControlled))
	for _, c := range []*opcua.Client{anon, cm2} {
		_, sc = f.call(t, c, block, block+lockInit, "")
		assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "no session is the controller")
	}
	_, sc = f.call(t, bob, controlID, controlID+releaseCtl)
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "without ConnectionAdmin")
	assert.Equal(t, true, f.value(t, controlID+isControlled))
	_, sc = f.call(t, cm2, controlID, controlID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc, "a ConnectionAdmin ends the control")
	assert.Equal(t, false, f.value(t, controlID+isControlled))
	assert.Equal(t, int32(0), f.lockStatus(t, cm2, controlID, controlID+establishCtl, ""))
}

// TestLockOwnerSecured: on a server with SecurityPolicy None and a secured
// endpoint, a client whose certificate the server validated is its
// ApplicationUri: another secured session of the same application is the
// owner, whatever its user, and keeps the control after the first session
// ends. A session on None that sends that ApplicationUri is not.
func TestLockOwnerSecured(t *testing.T) {
	t.Parallel()
	f := newOwnerFX(t, false, fxserver.ConnectionOptions{})
	p, err := testpki.Get()
	require.NoError(t, err)
	cm := f.secured(t, p.ClientCert, p.ClientKey, "cm")
	f.c = cm
	block := uint32(controlID + blockLock)
	require.Equal(t, int32(0), f.lockStatus(t, cm, controlID, controlID+establishCtl, ""))
	_, client, _ := f.lockProps(t, block)
	require.Equal(t, testpki.ClientAppURI, client)

	anon := f.none(t, testpki.ClientAppURI, "")
	bob := f.none(t, testpki.ClientAppURI, "bob")
	f.refusedAsOwner(t, anon, "anonymous on None")
	f.refusedAsOwner(t, bob, "bob on None")

	// The same application on another secured session.
	app := f.secured(t, p.ClientCert, p.ClientKey, "bob")
	assert.Equal(t, ua.StatusOK, f.writeValue(t, app, gainID, 3.0))
	assert.Equal(t, int32(0), f.lockStatus(t, app, block, block+lockRenew))
	assert.Equal(t, int32(0), f.lockStatus(t, app, block, block+lockExit))
	_, sc := f.call(t, anon, block, block+lockInit, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc)
	require.NoError(t, cm.Close(context.Background()))
	assert.Equal(t, int32(0), f.lockStatus(t, app, block, block+lockInit, ""), "the application still controls")
	// The Lock cm still held goes after its session, not with the answer.
	restrict := uint32(controlID + restrictLock)
	require.Eventually(t, func() bool {
		locked, _, _ := f.lockProps(t, restrict)
		return !locked
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, int32(0), f.lockStatus(t, app, restrict, restrict+lockInit, ""))
	assert.Equal(t, ua.StatusOK, f.writeValue(t, app, gainID, 4.0))
	assert.Equal(t, ua.StatusBadLocked, f.writeValue(t, anon, gainID, 4.0))
}

// TestLockOwnerUntrustedCertificates: with
// WithInsecureAcceptUntrustedClientCertificates the server validates no
// certificate, so a secured client is its session as on None: another
// certificate for the same ApplicationUri is not the owner.
func TestLockOwnerUntrustedCertificates(t *testing.T) {
	t.Parallel()
	f := newOwnerFX(t, true, fxserver.ConnectionOptions{})
	cert, key, err := testpki.SelfSigned("owner", ownerURI)
	require.NoError(t, err)
	other, otherKey, err := testpki.SelfSigned("claimer", ownerURI)
	require.NoError(t, err)
	cm := f.secured(t, cert, key, "cm")
	f.c = cm
	require.Equal(t, int32(0), f.lockStatus(t, cm, controlID, controlID+establishCtl, ""))

	claimers := []*opcua.Client{f.secured(t, other, otherKey, ""), f.secured(t, cert, key, "bob")}
	f.refusedAsOwner(t, claimers[0], "another certificate")
	f.refusedAsOwner(t, claimers[1], "another session")
	assert.Equal(t, ua.StatusOK, f.writeValue(t, cm, gainID, 5.0))

	// The Locks of the controlled group, free again, are the controller's.
	block := uint32(controlID + blockLock)
	assert.Equal(t, int32(0), f.lockStatus(t, cm, block, block+lockExit))
	for _, c := range claimers {
		_, sc := f.call(t, c, block, block+lockInit, "")
		assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "InitLock of the controlled group")
	}
	assert.Equal(t, int32(0), f.lockStatus(t, cm, block, block+lockInit, ""))
	_, sc := f.call(t, cm, controlID, controlID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc)
}

// TestLockOwnerSelfServiceAuthorizer: a ControlAuthorizer that lets clients
// release the control of groups they control themselves does not let a
// session that sends the controller's ApplicationUri on None release it:
// the caller has to be the controller (mayChange).
func TestLockOwnerSelfServiceAuthorizer(t *testing.T) {
	t.Parallel()
	f := newOwnerFX(t, false, fxserver.ConnectionOptions{ControlAuthorizer: func(_ context.Context, r fxserver.ControlRequest) ua.StatusCode {
		switch {
		case r.Caller == nil:
		case r.Operation == fxserver.ControlRelease:
			return ua.StatusOK
		case r.Operation == fxserver.ControlEstablish && (r.LockContext == "" || r.LockContext == r.Caller.ClientApplicationURI):
			return ua.StatusOK
		}
		return ua.StatusBadUserAccessDenied
	}})
	owner := f.none(t, ownerURI, "")
	f.c = owner
	require.Equal(t, int32(0), f.lockStatus(t, owner, controlID, controlID+establishCtl, ""))
	claimer := f.none(t, ownerURI, "")
	_, sc := f.call(t, claimer, controlID, controlID+releaseCtl)
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc)
	assert.Equal(t, true, f.value(t, controlID+isControlled))
	f.refusedAsOwner(t, claimer, "claimer")
	_, sc = f.call(t, owner, controlID, controlID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc)
	assert.Equal(t, false, f.value(t, controlID+isControlled))
}

// TestControlAuthorizerClientTrusted: the Caller of a ControlRequest tells a
// ClientApplicationURI the server validated a certificate for (ClientTrusted)
// from one the client only sent: on None, and with
// WithInsecureAcceptUntrustedClientCertificates, ClientTrusted is false, so a
// ControlAuthorizer that grants by ApplicationUri and ClientTrusted refuses a
// session that sends the ApplicationUri of another.
func TestControlAuthorizerClientTrusted(t *testing.T) {
	t.Parallel()
	byApplication := func(_ context.Context, r fxserver.ControlRequest) ua.StatusCode {
		if r.Caller != nil && r.Caller.ClientTrusted && r.Caller.ClientApplicationURI == testpki.ClientAppURI {
			return ua.StatusOK
		}
		return ua.StatusBadUserAccessDenied
	}
	f := newOwnerFX(t, false, fxserver.ConnectionOptions{ControlAuthorizer: byApplication})
	p, err := testpki.Get()
	require.NoError(t, err)
	claimer := f.none(t, testpki.ClientAppURI, "")
	f.c = claimer
	_, sc := f.call(t, claimer, controlID, controlID+establishCtl, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "the ApplicationUri sent on None")
	block := uint32(controlID + blockLock)
	_, sc = f.call(t, claimer, block, block+lockInit, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc)
	app := f.secured(t, p.ClientCert, p.ClientKey, "")
	assert.Equal(t, int32(0), f.lockStatus(t, app, controlID, controlID+establishCtl, ""), "the validated application")
	f.refusedAsOwner(t, claimer, "the ApplicationUri sent on None")
	_, sc = f.call(t, app, controlID, controlID+releaseCtl)
	require.Equal(t, ua.StatusOK, sc)

	u := newOwnerFX(t, true, fxserver.ConnectionOptions{ControlAuthorizer: byApplication})
	cert, key, err := testpki.SelfSigned("claimer", testpki.ClientAppURI)
	require.NoError(t, err)
	untrusted := u.secured(t, cert, key, "")
	u.c = untrusted
	_, sc = u.call(t, untrusted, controlID, controlID+establishCtl, "")
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "a certificate the server did not validate")
}
