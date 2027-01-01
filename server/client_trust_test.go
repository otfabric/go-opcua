// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// caList trusts the CA of the test PKI, with or without its revocation list.
func caList(p *testpki.PKI, crl bool) *ua.TrustListDataType {
	d := &ua.TrustListDataType{TrustedCertificates: [][]byte{p.CACert}}
	if crl {
		d.TrustedCrls = [][]byte{p.CACRL}
	}
	return d
}

func TestClientTrustListOptions(t *testing.T) {
	p := pushPKI(t)
	junk := &ua.TrustListDataType{TrustedCertificates: [][]byte{{1}}}
	for name, o := range map[string]Option{
		"nil list":     WithClientTrustList(nil),
		"invalid list": WithClientTrustList(junk),
		"validation":   WithTrustListValidation(ua.TrustListValidationOptionsSuppressHostNameInvalid),
		"https":        WithPushManagement(PushManagement{HTTPSTrustListValidation: ua.TrustListValidationOptionsCheckRevocationStatusOnline}),
		"users":        WithPushManagement(PushManagement{UserTokenTrustListValidation: ua.TrustListValidationOptionsSuppressCertificateExpired}),
		"group": WithPushManagement(PushManagement{CertificateGroups: []CertificateGroup{{Name: "a",
			TrustListValidation: ua.TrustListValidationOptionsSuppressIssuerCertificateExpired}}}),
		"anchors": WithClientCertificateTrustList([]byte{1}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(InsecureNoSecurity(), o)
			require.Error(t, err)
		})
	}
	_, err := New(InsecureNoSecurity(), WithClientTrustList(caList(p, true)), WithPushManagement(PushManagement{}))
	require.Error(t, err, "push management has its own trust list")

	s, err := New(InsecureNoSecurity(), WithClientTrustList(caList(p, true)))
	require.NoError(t, err)
	require.Error(t, s.SetClientTrustList(nil))
	require.Error(t, s.SetClientTrustList(junk))
	require.NoError(t, s.cfg.clientCertificateValidator(p.IssuedCert), "the list stays")
	require.NoError(t, s.cfg.clientCertificateValidator(nil), "no certificate")
	require.Equal(t, ua.StatusBadCertificateInvalid, s.cfg.clientCertificateValidator([]byte{1}))
	long := slices.Concat(p.IssuedCert, bytes.Repeat(p.CACert, 16))
	require.Equal(t, ua.StatusBadCertificateInvalid, s.cfg.clientCertificateValidator(long), "more certificates than a peer may present")
	require.NoError(t, s.cfg.clientCertificateValidator(long[:len(long)-len(p.CACert)]))
	require.NoError(t, s.SetClientTrustList(caList(p, false)))
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, s.cfg.clientCertificateValidator(p.IssuedCert))

	// The validator of the application replaces the list.
	s, err = New(InsecureNoSecurity(), WithClientTrustList(caList(p, true)), WithClientCertificateValidator(func([]byte) error { return nil }))
	require.NoError(t, err)
	require.Error(t, s.SetClientTrustList(caList(p, true)))
	require.Equal(t, ua.StatusOK, s.cfg.checkClientCertificate([]byte{1}).status())
}

// TestSetClientTrustList_VirtualChannelSessions: a session of opc.https or
// opcua+uajson has no SecureChannel of its own that would be closed, "When the
// TrustList changes the Server shall re-evaluate the Certificate associated
// with any open Sessions and SecureChannels" (Part 12 §7.8.2.5).
func TestSetClientTrustList_VirtualChannelSessions(t *testing.T) {
	p := pushPKI(t)
	srv, _, audits := auditTestServer(t, WithClientTrustList(caList(p, true)), WithTrustListValidation(ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown))
	vsc := scNone()
	srv.hs = &httpsServer{vc: &virtualChannels{channels: map[string]*virtualChannel{ua.SecurityPolicyURIBasic256Sha256: {sc: vsc}}}}
	newSession := func(sc *uasc.SecureChannel, cert []byte) *session {
		s := srv.sb.NewSession()
		s.channel.Store(sc)
		s.remoteCertificate = cert
		return s
	}
	open := func(s *session) bool { return srv.sb.peek(s.AuthTokenID) != nil }
	ca, none, tcp := newSession(vsc, p.IssuedCert), newSession(vsc, nil), newSession(scNone(), p.IssuedCert)

	require.NoError(t, srv.SetClientTrustList(caList(p, true)))
	srv.cb.wg.Wait()
	require.True(t, open(ca))
	require.NoError(t, srv.SetClientTrustList(caList(p, false)))
	srv.cb.wg.Wait()
	require.False(t, open(ca), "its issuer has no revocation list")
	require.True(t, open(none))
	require.True(t, open(tcp), "its channel is closed instead")
	evs := audits(id.AuditCertificateRevokedEventType)
	require.Len(t, evs, 1)
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, fieldOf(evs[0], "StatusCodeId"))
	require.Equal(t, false, fieldOf(evs[0], "Status"))

	// A server that is closed checks nothing.
	late := newSession(vsc, p.IssuedCert)
	srv.cb.mu.Lock()
	srv.cb.closed = true
	srv.cb.mu.Unlock()
	require.NoError(t, srv.SetClientTrustList(caList(p, false)))
	srv.cb.wg.Wait()
	require.True(t, open(late))
}

// TestCreateSession_CertificateAudit: the client is told
// Bad_SecurityChecksFailed; the audit and the Rejection have the detail, and
// "The Service audit event in its message text shall include the audit EventId
// of the AuditCertificateEventType" (Part 4 §6.1.3).
func TestCreateSession_CertificateAudit(t *testing.T) {
	p := pushPKI(t)
	rec := &rejectRecorder{}
	srv, _, audits := auditTestServer(t, WithClientTrustList(caList(p, false)), WithSessionObserver(rec))
	reinitHandlers(t, srv)
	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RemoteCertificate: p.IssuedCert,
	})
	resp := srv.serve(context.Background(), sc, 1, &ua.CreateSessionRequest{
		RequestHeader:           auditHeader(nil),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientCertificate:       p.IssuedCert,
		ClientDescription:       &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI},
		ClientNonce:             make([]byte, 32),
	})
	require.Equal(t, ua.StatusBadSecurityChecksFailed, resp.Header().ServiceResult)
	settle(srv)
	require.Len(t, rec.got, 1)
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, rec.got[0].Status)
	cert := audits(id.AuditCertificateRevokedEventType)
	require.Len(t, cert, 1)
	create := audits(id.AuditCreateSessionEventType)
	require.Len(t, create, 1)
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, fieldOf(create[0], "StatusCodeId"))
	require.Contains(t, fieldOf(create[0], "Message").(*ua.LocalizedText).Text, hex.EncodeToString(cert[0].EventID()))
}

// TestUserCertificateTrustChange: the certificate of an X.509 user identity
// token is re-evaluated when the trust list of users changes, also when it
// changed while the token was validated (Part 12 §7.10.9).
func TestUserCertificateTrustChange(t *testing.T) {
	p := pushPKI(t)
	s := newPushServer(t, PushManagement{UserTokenTrustList: caList(p, true)})
	user := func() *session {
		x := s.sb.NewSession()
		x.channel.Store(scNone())
		x.setIdentity(&ua.X509IdentityToken{CertificateData: p.IssuedCert}, issuedUser{}, time.Time{}, func() {})
		return x
	}
	open := func(x *session) bool { return s.sb.peek(x.AuthTokenID) != nil }
	setUsers := func(d *ua.TrustListDataType) {
		tl, sc := newTrustList(d, 0)
		require.Equal(t, ua.StatusOK, sc)
		s.push.groups[groupUserToken].trust.Store(tl)
		s.push.mu.Lock()
		defer s.push.mu.Unlock()
		s.push.recheckLocked(map[groupKind]*trustList{groupUserToken: tl})
	}
	a := user()
	named := s.sb.NewSession()
	named.setIdentity(&ua.UserNameIdentityToken{UserName: "alice"}, issuedUser{}, time.Time{}, func() {})
	setUsers(caList(p, true))
	s.cb.wg.Wait()
	require.True(t, open(a))
	setUsers(caList(p, false))
	s.cb.wg.Wait()
	require.False(t, open(a), "the CA has no revocation list")
	require.True(t, open(named))

	// The list changed after the validation of the token began.
	b := user()
	req := &ua.ActivateSessionRequest{RequestHeader: auditHeader(b), UserIdentityToken: ua.NewExtensionObject(&ua.X509IdentityToken{CertificateData: p.IssuedCert})}
	_, rep := s.withCertReport(context.Background(), req)
	s.activateSessionDone(scNone(), req, ua.StatusOK, rep)
	s.cb.wg.Wait()
	require.True(t, open(b), "it did not change")
	rep.users--
	s.activateSessionDone(scNone(), req, ua.StatusOK, rep)
	s.cb.wg.Wait()
	require.False(t, open(b))
}

// TestUserCertificateTrustChangeExpired: a change of the trust list of users
// does not close the session of a user whose certificate expired, which the
// expiration of the identity is for (Part 4 §7.40.5); a revoked one it does.
func TestUserCertificateTrustChangeExpired(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "users CA"}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "alice"}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	user, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), key)
	require.NoError(t, err)
	crl, err := testpki.NewCRL(ca, key, nil)
	require.NoError(t, err)
	revoked, err := testpki.NewCRL(ca, key, nil, leaf)
	require.NoError(t, err)

	s := newPushServer(t, PushManagement{UserTokenTrustList: &ua.TrustListDataType{}})
	x := s.sb.NewSession()
	tok := &ua.X509IdentityToken{CertificateData: user}
	x.setIdentity(tok, issuedUser{}, now.Add(-time.Hour), func() {})
	require.Equal(t, ua.StatusBadCertificateTimeInvalid, s.push.checkUser(user).status())
	setUsers := func(crl []byte) {
		require.NoError(t, s.SetGroupTrustList(context.Background(), ua.NewNumericNodeID(0, id.ServerConfigurationCertificateGroupsDefaultUserTokenGroup),
			&ua.TrustListDataType{TrustedCertificates: [][]byte{ca.Raw}, TrustedCrls: [][]byte{crl}}))
		s.cb.wg.Wait()
	}
	setUsers(crl)
	require.NotNil(t, s.sb.peek(x.AuthTokenID))
	setUsers(revoked)
	require.Nil(t, s.sb.peek(x.AuthTokenID))

	// A session that has another identity by now.
	require.True(t, x.hasIdentity(nil))
	require.True(t, x.hasIdentity(tok))
	require.False(t, x.hasIdentity(&ua.X509IdentityToken{CertificateData: user}))
}

func TestCertCheckStatus(t *testing.T) {
	require.Equal(t, ua.StatusOK, certCheck{}.status())
	require.Equal(t, ua.StatusBadCertificateUntrusted, certCheck{err: errors.New("no")}.status())
	require.Equal(t, ua.StatusBadCertificateRevoked, certCheck{err: ua.StatusBadCertificateRevoked}.status())
	require.Equal(t, time.Duration(0), time.Duration((*pushManager)(nil).userChanges()))
	reportCheck(context.Background(), certCheck{}) // a request without a report
}

// failingStore fails every write.
type failingStore struct{ CertificateStore }

func (failingStore) StoreTrustList(context.Context, *ua.TrustListDataType) error {
	return errors.New("disk full")
}

// TestSetGroupTrustList: the application replaces the trust list of a group of
// push management, between the transactions of the Clients.
func TestSetGroupTrustList(t *testing.T) {
	p := pushPKI(t)
	ctx := context.Background()
	app := ua.NewNumericNodeID(0, id.ServerConfigurationCertificateGroupsDefaultApplicationGroup)
	s := newPushServer(t, PushManagement{TrustList: caList(p, false), MaxTrustListSize: 1 << 16})
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, s.push.validateClient(p.IssuedCert))
	require.NoError(t, s.SetClientTrustList(caList(p, true)))
	require.NoError(t, s.push.validateClient(p.IssuedCert))
	require.Equal(t, [][]byte{p.CACRL}, s.TrustList().TrustedCrls)
	require.NoError(t, s.SetGroupTrustList(ctx, app, caList(p, false)))
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, s.push.validateClient(p.IssuedCert))

	require.Equal(t, ua.StatusBadInvalidArgument, s.SetClientTrustList(nil))
	require.Equal(t, ua.StatusBadInvalidArgument, s.SetGroupTrustList(ctx, nil, caList(p, true)))
	require.Equal(t, ua.StatusBadInvalidArgument, s.SetGroupTrustList(ctx, ua.NewStringNodeID(1, "x"), caList(p, true)))
	require.Equal(t, ua.StatusBadCertificateInvalid, s.SetClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{{1}}}))
	require.Equal(t, ua.StatusBadNotSupported, newTestServer().SetGroupTrustList(ctx, app, caList(p, true)))

	// A Client has the TrustList open, then a transaction.
	admin, _ := adminCtx(s)
	const tlNode = id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustList
	out, sc := pushCall(t, s, admin, tlNode, id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListOpen, byte(1))
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, ua.StatusBadInvalidState, s.SetClientTrustList(caList(p, true)))
	_, sc = pushCall(t, s, admin, tlNode, id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListClose, out[0].Value())
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, admin, tlNode, id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListAddCertificate, p.ClientCert, true)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, ua.StatusBadTransactionPending, s.SetClientTrustList(caList(p, true)))
	_, sc = pushCall(t, s, admin, scObj, mCancel)
	require.Equal(t, ua.StatusOK, sc)
	require.NoError(t, s.SetClientTrustList(caList(p, true)))

	s = newPushServer(t, PushManagement{TrustList: caList(p, false), Store: failingStore{}})
	require.Equal(t, ua.StatusBadInternalError, s.SetClientTrustList(caList(p, true)))
	require.Equal(t, ua.StatusBadCertificateRevocationUnknown, s.push.validateClient(p.IssuedCert), "the list stays")
}

// TestCreateSession_ChannelCertificate: "If the SecurityMode is not None, the
// Server shall verify that this ApplicationInstanceCertificate is the same as
// the one it used to create the SecureChannel" (Part 4 §5.7.2.2).
func TestCreateSession_ChannelCertificate(t *testing.T) {
	p := pushPKI(t)
	srv := newTestServer()
	svc := &SessionService{srv: srv}
	channel := func(mode ua.MessageSecurityMode, cert []byte) *uasc.SecureChannel {
		if mode == ua.MessageSecurityModeNone {
			return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: mode})
		}
		return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, SecurityMode: mode,
			Certificate: p.ServerCert, LocalPrivateKey: p.ServerKey, RemoteCertificate: cert})
	}
	sign, encrypt := ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	https := channel(sign, nil)
	srv.hs = &httpsServer{vc: &virtualChannels{channels: map[string]*virtualChannel{"": {sc: https}}}}
	chain := slices.Concat(p.IssuedCert, p.CACert)
	for name, tc := range map[string]struct {
		sc   *uasc.SecureChannel
		cert []byte
		want ua.StatusCode
	}{
		"same, Sign":            {channel(sign, p.IssuedCert), p.IssuedCert, ua.StatusOK},
		"same, SignAndEncrypt":  {channel(encrypt, p.IssuedCert), p.IssuedCert, ua.StatusOK},
		"without the issuers":   {channel(sign, chain), p.IssuedCert, ua.StatusOK},
		"with the issuers":      {channel(sign, p.IssuedCert), chain, ua.StatusOK},
		"other, Sign":           {channel(sign, p.ClientCert), p.IssuedCert, ua.StatusBadSecurityChecksFailed},
		"other, SignAndEncrypt": {channel(encrypt, p.IssuedCert), p.ClientCert, ua.StatusBadSecurityChecksFailed},
		"none":                  {channel(sign, p.IssuedCert), nil, ua.StatusBadCertificateURIInvalid},
		"channel without":       {channel(sign, nil), p.IssuedCert, ua.StatusBadSecurityChecksFailed},
		"policy None":           {channel(ua.MessageSecurityModeNone, nil), p.IssuedCert, ua.StatusOK},
		"https":                 {https, p.IssuedCert, ua.StatusOK},
	} {
		n := srv.sb.count()
		_, err := svc.CreateSession(context.Background(), tc.sc, &ua.CreateSessionRequest{
			RequestHeader:           reqHeader(),
			EndpointURL:             "opc.tcp://localhost:4840",
			RequestedSessionTimeout: 60000,
			ClientCertificate:       tc.cert,
			ClientDescription:       &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI},
			ClientNonce:             make([]byte, 32),
		}, 1)
		if tc.want == ua.StatusOK {
			require.NoError(t, err, name)
			n++
		} else {
			require.ErrorIs(t, err, tc.want, name)
		}
		require.Equal(t, n, srv.sb.count(), name)
	}
}

// TestRecheckApplications: "If the SecureChannel does not use
// ApplicationInstanceCertificates, the OPC UA Application should execute
// ApplicationInstanceCertificate checks for the Session at a rate used for
// SecureChannel renewals" (Part 4 §6.1.7), with the validator of the
// application too, and when the client activates the session again.
func TestRecheckApplications(t *testing.T) {
	p := pushPKI(t)
	var refuse atomic.Pointer[error]
	set := func(err error) { refuse.Store(&err) }
	set(nil)
	var exit atomic.Bool
	srv, _, audits := auditTestServer(t, WithClientCertificateValidator(func([]byte) error {
		if exit.Load() {
			runtime.Goexit()
		}
		err := refuse.Load()
		if err == nil {
			panic("validator")
		}
		return *err
	}))
	reinitHandlers(t, srv)
	const policy = ua.SecurityPolicyURIBasic256Sha256
	channel := func(local, remote []byte, key crypto.Signer) *uasc.SecureChannel {
		return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: ua.MessageSecurityModeSign,
			Certificate: local, LocalPrivateKey: key, RemoteCertificate: remote})
	}
	client := channel(p.ClientCert, p.ServerCert, p.ClientKey)
	https, tcp := channel(p.ServerCert, nil, p.ServerKey), channel(p.ServerCert, p.ClientCert, p.ServerKey)
	srv.hs = &httpsServer{vc: &virtualChannels{channels: map[string]*virtualChannel{policy: {sc: https}}}}
	offerTokens(srv, policy, ua.MessageSecurityModeSign, ua.UserTokenTypeAnonymous)
	web := *srv.endpoints[len(srv.endpoints)-1]
	web.TransportProfileURI = ua.TransportProfileHTTPS
	srv.endpoints = append(srv.endpoints, &web)

	svc := &SessionService{srv: srv}
	create := func(sc *uasc.SecureChannel) *session {
		resp, err := svc.CreateSession(context.Background(), sc, &ua.CreateSessionRequest{
			RequestHeader:           reqHeader(),
			EndpointURL:             "opc.tcp://localhost:4840",
			RequestedSessionTimeout: 60000,
			ClientCertificate:       p.ClientCert,
			ClientDescription:       &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI},
			ClientNonce:             make([]byte, 32),
		}, 1)
		require.NoError(t, err)
		return srv.sb.Session(resp.(*ua.CreateSessionResponse).AuthenticationToken)
	}
	activate := func(sc *uasc.SecureChannel, sess *session) error {
		sig, _, err := client.NewActivateSessionSignature(p.ServerCert, sess.serverNonce, nil)
		require.NoError(t, err)
		_, err = svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
			RequestHeader:   &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
			ClientSignature: &ua.SignatureData{Signature: sig},
		}, 1)
		return err
	}
	open := func(s *session) bool { return srv.sb.peek(s.AuthTokenID) != nil }
	recheck := func(after time.Duration) {
		srv.recheckApplications(time.Now().Add(after))
		srv.cb.wg.Wait()
	}

	a, b, c := create(https), create(tcp), create(https)
	require.NoError(t, activate(https, a))
	require.NoError(t, activate(tcp, b))
	recheck(2 * certRecheckInterval)
	require.NoError(t, activate(https, a))
	require.True(t, open(a) && open(b) && open(c), "the certificate is accepted")

	// Only when it is due, which is an interval after the last time.
	set(ua.StatusBadCertificateTimeInvalid)
	recheck(2 * certRecheckInterval)
	require.True(t, open(a))
	require.Empty(t, audits(id.AuditCertificateExpiredEventType))

	// When the session is activated again: the client is told
	// Bad_SecurityChecksFailed or the error Table 100 has for it.
	require.NoError(t, activate(tcp, b), "its channel is validated instead")
	require.ErrorIs(t, activate(https, a), trustlist.ServiceStatus(ua.StatusBadCertificateTimeInvalid))
	require.False(t, open(a))
	require.Len(t, audits(id.AuditCertificateExpiredEventType), 1)

	// At the rate of the renewals.
	recheck(4 * certRecheckInterval)
	require.False(t, open(c))
	require.True(t, open(b))
	require.Len(t, audits(id.AuditCertificateExpiredEventType), 1)

	// A validator that panics accepts nothing.
	set(nil)
	d := create(https)
	refuse.Store(nil)
	recheck(2 * certRecheckInterval)
	require.False(t, open(d))

	// So does one that ends the goroutine (runtime.Goexit).
	set(nil)
	e := create(https)
	exit.Store(true)
	recheck(2 * certRecheckInterval)
	require.False(t, open(e))
}
