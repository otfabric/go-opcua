// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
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
	srv.initHandlers()
	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
	})
	resp := srv.serve(context.Background(), sc, 1, &ua.CreateSessionRequest{
		RequestHeader:           auditHeader(nil),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientCertificate:       p.IssuedCert,
		ClientDescription:       &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI},
		ClientNonce:             []byte("n"),
	})
	require.Equal(t, ua.StatusBadSecurityChecksFailed, resp.Header().ServiceResult)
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
		x.setIdentity(&ua.X509IdentityToken{CertificateData: p.IssuedCert}, issuedUser{})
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
	named.setIdentity(&ua.UserNameIdentityToken{UserName: "alice"}, issuedUser{})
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
