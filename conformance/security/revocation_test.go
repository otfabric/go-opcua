// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The validation of peer certificates against a trust list (Part 4 §6.1.3
// Table 100): the same cases for each role that validates one, so that the
// roles cannot differ.

const (
	suppressUnknown       = ua.TrustListValidationOptionsSuppressRevocationStatusUnknown
	suppressIssuerUnknown = ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown
)

// revocationCase is a peer certificate, the trust list it is validated
// against and the result.
type revocationCase struct {
	name string
	peer *testpki.Identity
	list *ua.TrustListDataType
	opts ua.TrustListValidationOptions
	// want is the StatusCode of the step that fails, suppressed are those
	// of the steps that fail and are suppressed.
	want       ua.StatusCode
	suppressed []ua.StatusCode
}

func newCRL(t *testing.T, ca *testpki.Identity, change func(*x509.RevocationList), revoked ...*testpki.Identity) []byte {
	t.Helper()
	var certs []*x509.Certificate
	for _, c := range revoked {
		certs = append(certs, c.X509)
	}
	der, err := testpki.NewCRL(ca.X509, ca.Key, change, certs...)
	require.NoError(t, err)
	return der
}

// revocationCases returns the cases for a peer with the ApplicationUri uri.
func revocationCases(t *testing.T, uri string) []revocationCase {
	t.Helper()
	p := newTrustPKI(t)
	leaf, err := testpki.NewIdentity(testpki.CurveP256, "revocation leaf", uri, p.inter.X509, p.inter.Key)
	require.NoError(t, err)
	self, err := testpki.NewIdentity(testpki.CurveP256, "revocation self-signed", uri, nil, nil)
	require.NoError(t, err)
	impostor, err := testpki.NewCA(testpki.CurveP256, "trust intermediate") // the name of inter, another key
	require.NoError(t, err)

	rootCRL, interCRL := crlOf(t, p.root), crlOf(t, p.inter)
	expired := func(l *x509.RevocationList) {
		l.ThisUpdate, l.NextUpdate = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	}
	future := func(l *x509.RevocationList) {
		l.ThisUpdate, l.NextUpdate = time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	}
	tampered := append([]byte{}, interCRL...)
	tampered[len(tampered)-1] ^= 1
	// list has the intermediate CA as an issuer and the revocation lists
	// given, of the root and of the intermediate CA.
	list := func(root, inter []byte) *ua.TrustListDataType {
		d := &ua.TrustListDataType{TrustedCertificates: [][]byte{p.root.Cert}, IssuerCertificates: [][]byte{p.inter.Cert}}
		if root != nil {
			d.TrustedCrls = [][]byte{root}
		}
		if inter != nil {
			d.IssuerCrls = [][]byte{inter}
		}
		return d
	}
	both := suppressUnknown | suppressIssuerUnknown
	unknown, issuerUnknown := ua.StatusBadCertificateRevocationUnknown, ua.StatusBadCertificateIssuerRevocationUnknown
	return []revocationCase{
		{name: "current lists", peer: leaf, list: list(rootCRL, interCRL)},
		{name: "current lists, offline check", peer: leaf, list: list(rootCRL, interCRL), opts: ua.TrustListValidationOptionsCheckRevocationStatusOffline},
		{name: "no list of the issuer", peer: leaf, list: list(rootCRL, nil), want: unknown},
		{name: "no list of the root", peer: leaf, list: list(nil, interCRL), want: issuerUnknown},
		{name: "no list", peer: leaf, list: list(nil, nil), want: unknown},
		{name: "expired list of the issuer", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, expired)), want: unknown},
		{name: "expired list of the root", peer: leaf, list: list(newCRL(t, p.root, expired), interCRL), want: issuerUnknown},
		{name: "list not yet valid", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, future)), want: unknown},
		{name: "list of the root not yet valid", peer: leaf, list: list(newCRL(t, p.root, future), interCRL), want: issuerUnknown},
		{name: "list of another issuer", peer: leaf, list: list(rootCRL, rootCRL), want: unknown},
		{name: "list of an issuer of the same name", peer: leaf, list: list(rootCRL, newCRL(t, impostor, nil, leaf)), want: unknown},
		{name: "bad signature of the list", peer: leaf, list: list(rootCRL, tampered), want: unknown},
		{name: "revoked leaf", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, nil, leaf)), want: ua.StatusBadCertificateRevoked},
		{name: "revoked intermediate", peer: leaf, list: list(newCRL(t, p.root, nil, p.inter), interCRL), want: ua.StatusBadCertificateIssuerRevoked},
		{name: "revoked leaf, expired list", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, expired, leaf)), want: ua.StatusBadCertificateRevoked},
		{name: "revoked intermediate, no list of the issuer", peer: leaf, list: list(newCRL(t, p.root, nil, p.inter), nil), want: ua.StatusBadCertificateIssuerRevoked},

		{name: "trusted self-signed", peer: self, list: &ua.TrustListDataType{TrustedCertificates: [][]byte{self.Cert}}},
		{name: "untrusted self-signed", peer: self, list: list(rootCRL, interCRL), want: ua.StatusBadCertificateUntrusted},
		{name: "self-signed issuer only", peer: self, list: &ua.TrustListDataType{IssuerCertificates: [][]byte{self.Cert}}, want: ua.StatusBadCertificateUntrusted},
		{name: "issuers only", peer: leaf, want: ua.StatusBadCertificateUntrusted, list: &ua.TrustListDataType{
			IssuerCertificates: [][]byte{p.root.Cert, p.inter.Cert}, IssuerCrls: [][]byte{rootCRL, interCRL}}},
		{name: "unknown issuer", peer: leaf, list: &ua.TrustListDataType{TrustedCertificates: [][]byte{p.root.Cert}, TrustedCrls: [][]byte{rootCRL}}, want: ua.StatusBadCertificateChainIncomplete},
		{name: "trusted certificate of a CA", peer: leaf, list: &ua.TrustListDataType{TrustedCertificates: [][]byte{leaf.Cert},
			IssuerCertificates: [][]byte{p.root.Cert, p.inter.Cert}, IssuerCrls: [][]byte{rootCRL, interCRL}}},
		{name: "trusted certificate of a CA, no list", peer: leaf, want: unknown, list: &ua.TrustListDataType{TrustedCertificates: [][]byte{leaf.Cert},
			IssuerCertificates: [][]byte{p.root.Cert, p.inter.Cert}, IssuerCrls: [][]byte{rootCRL}}},
		{name: "trusted certificate of a CA, revoked", peer: leaf, want: ua.StatusBadCertificateRevoked, opts: both, list: &ua.TrustListDataType{TrustedCertificates: [][]byte{leaf.Cert},
			IssuerCertificates: [][]byte{p.root.Cert, p.inter.Cert}, IssuerCrls: [][]byte{rootCRL, newCRL(t, p.inter, nil, leaf)}}},

		{name: "suppressed", peer: leaf, list: list(rootCRL, nil), opts: suppressUnknown, suppressed: []ua.StatusCode{unknown}},
		{name: "expired, suppressed", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, expired)), opts: suppressUnknown, suppressed: []ua.StatusCode{unknown}},
		{name: "issuer suppressed", peer: leaf, list: list(nil, interCRL), opts: suppressIssuerUnknown, suppressed: []ua.StatusCode{issuerUnknown}},
		{name: "both suppressed", peer: leaf, list: list(nil, nil), opts: both, suppressed: []ua.StatusCode{unknown, issuerUnknown}},
		{name: "nothing to suppress", peer: leaf, list: list(rootCRL, interCRL), opts: both},
		{name: "the other suppressed", peer: leaf, list: list(nil, interCRL), opts: suppressUnknown, want: issuerUnknown},
		{name: "the issuer suppressed only", peer: leaf, list: list(rootCRL, nil), opts: suppressIssuerUnknown, want: unknown},
		{name: "one of two suppressed", peer: leaf, list: list(nil, nil), opts: suppressUnknown, want: issuerUnknown},
		{name: "revoked leaf, suppressed", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, nil, leaf)), opts: both, want: ua.StatusBadCertificateRevoked},
		{name: "revoked intermediate, suppressed", peer: leaf, list: list(newCRL(t, p.root, nil, p.inter), nil), opts: both, want: ua.StatusBadCertificateIssuerRevoked},
		{name: "revoked leaf, expired list, suppressed", peer: leaf, list: list(rootCRL, newCRL(t, p.inter, expired, leaf)), opts: both, want: ua.StatusBadCertificateRevoked},
		{name: "untrusted, suppressed", peer: self, list: list(nil, nil), opts: both, want: ua.StatusBadCertificateUntrusted},
	}
}

// TestRevocation_Client: the server certificate, validated by a client.
func TestRevocation_Client(t *testing.T) {
	for _, tt := range revocationCases(t, serverAppURI) {
		t.Run(tt.name, func(t *testing.T) {
			u, ep := eccServer(t, tt.peer)
			_, err := dialClient(t, u, trustClientOpts(t, ep, opcua.TrustList(tt.list), opcua.TrustListValidation(tt.opts))...)
			if tt.want != ua.StatusOK {
				require.ErrorIs(t, err, tt.want)
				return
			}
			require.NoError(t, err)
		})
	}
}

// certAudit is an event of a subtype of AuditCertificateEventType.
type certAudit struct {
	typ     uint32
	status  bool
	code    ua.StatusCode
	eventID string
}

// auditWatcher collects the audit events of a server.
type auditWatcher struct {
	url string
	ch  <-chan *opcua.PublishNotificationData
}

func watchAudits(t *testing.T, url string) *auditWatcher {
	t.Helper()
	watcher := newClient(t, url)
	filter := ua.NewEventFilter().SelectPaths("EventType", "Status", "StatusCodeId", "EventId", "Certificate", "Message", "CertificateErrorEventId").Build()
	sub, ch, err := watcher.NewSubscription().Interval(20*time.Millisecond).MonitorEvents(filter, ua.NewNumericNodeID(0, id.Server)).Start(context.Background())
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	return &auditWatcher{url: url, ch: ch}
}

// until dials with a certificate no trust list trusts and returns the events
// of the certificate cert reported before that of the other one, and the
// messages and certificate events of the services that failed.
func (w *auditWatcher) until(t *testing.T, ep *ua.EndpointDescription, cert []byte) (events []certAudit, messages []string, errorIDs map[string]bool) {
	t.Helper()
	marker, err := testpki.NewIdentity(testpki.CurveP256, "marker", clientAppURI, nil, nil)
	require.NoError(t, err)
	_, err = dialClient(t, w.url, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(marker.Cert), opcua.PrivateKeySigner(marker.Key), opcua.InsecureSkipVerify())
	require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
	errorIDs = map[string]bool{}
	deadline := time.After(waitTimeout)
	for {
		select {
		case msg := <-w.ch:
			enl, ok := msg.Value.(*ua.EventNotificationList)
			if !ok {
				continue
			}
			for _, e := range enl.Events {
				f := e.EventFields
				typ, _ := f[0].Value().(*ua.NodeID)
				der, _ := f[4].Value().([]byte)
				switch string(der) {
				case string(marker.Cert):
					return events, messages, errorIDs
				case string(cert):
					events = append(events, certAudit{typ.IntID(), f[1].Value().(bool), f[2].Value().(ua.StatusCode), hex.EncodeToString(f[3].Value().([]byte))})
				case "":
					if f[1].Value() == false {
						messages = append(messages, f[5].Value().(*ua.LocalizedText).Text)
					}
				}
				if b, _ := f[6].Value().([]byte); b != nil {
					errorIDs[hex.EncodeToString(b)] = true
				}
			}
		case <-deadline:
			t.Fatal("no audit event of the marker")
		}
	}
}

// requireAudits checks the audit events of the validation of a certificate:
// "Suppressed validation errors are always reported via auditing" (Part 4
// §6.1.3), with the type of the step in Table 100; an event of a refusal is
// named by the message of the service event.
func (tt *revocationCase) requireAudits(t *testing.T, w *auditWatcher, ep *ua.EndpointDescription) {
	t.Helper()
	typ := map[ua.StatusCode]uint32{
		ua.StatusBadCertificateUntrusted:               id.AuditCertificateUntrustedEventType,
		ua.StatusBadCertificateChainIncomplete:         id.AuditCertificateInvalidEventType,
		ua.StatusBadCertificateRevoked:                 id.AuditCertificateRevokedEventType,
		ua.StatusBadCertificateIssuerRevoked:           id.AuditCertificateRevokedEventType,
		ua.StatusBadCertificateRevocationUnknown:       id.AuditCertificateRevokedEventType,
		ua.StatusBadCertificateIssuerRevocationUnknown: id.AuditCertificateRevokedEventType,
	}
	events, messages, _ := w.until(t, ep, tt.peer.Cert)
	var want []certAudit
	for _, sc := range tt.suppressed {
		want = append(want, certAudit{typ: typ[sc], status: true, code: sc})
	}
	if tt.want != ua.StatusOK {
		want = append(want, certAudit{typ: typ[tt.want], code: tt.want})
	}
	if len(want) == 0 {
		require.Empty(t, events)
		return
	}
	// The SecureChannel and the Session are validated one after the other.
	require.Zero(t, len(events)%len(want), "%v", events)
	require.NotEmpty(t, events)
	for i, ev := range events {
		eventID := ev.eventID
		ev.eventID = ""
		require.Equal(t, want[i%len(want)], ev)
		if !ev.status {
			require.Contains(t, messages[len(messages)-1], eventID)
		}
	}
}

// revocationServerOpts are the options of a server whose clients are
// validated; it accepts Anonymous over None for the watcher.
func revocationServerOpts(t *testing.T) []server.Option {
	t.Helper()
	srv := conformkit.PKI(t).ECC.Server[testpki.CurveP256]
	return []server.Option{
		server.ApplicationIdentity(srv.Cert, srv.Key),
		server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeCertificate),
		server.WithAuditing(true),
		testutil.AdminRoles(), // the watcher receives audit events
	}
}

func revocationEndpoint(t *testing.T, u string) *ua.EndpointDescription {
	t.Helper()
	return endpointFor(t, u, ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt)
}

// dialAs connects with the application certificate id.
func dialAs(t *testing.T, u string, ep *ua.EndpointDescription, id *testpki.Identity, opts ...opcua.Option) (*opcua.Client, error) {
	t.Helper()
	return dialClient(t, u, append([]opcua.Option{
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key), opcua.InsecureSkipVerify(),
	}, opts...)...)
}

// dialAsUser is dialAs with the X.509 user identity token of user.
func dialAsUser(t *testing.T, u string, ep *ua.EndpointDescription, id, user *testpki.Identity) (*opcua.Client, error) {
	t.Helper()
	return dialClient(t, u, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeCertificate),
		opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key), opcua.InsecureSkipVerify(),
		opcua.AuthCertificate(user.Cert), opcua.AuthPrivateKeySigner(user.Key))
}

// TestRevocation_Server: the client certificate, validated by a server with a
// trust list of its own or with push management. "If this check fails on the
// Server side, the error Bad_SecurityChecksFailed shall be reported back to
// the Client" (Part 4 §6.1.3 Table 100).
func TestRevocation_Server(t *testing.T) {
	for role, opt := range map[string]func(*ua.TrustListDataType) server.Option{
		"TrustList": func(d *ua.TrustListDataType) server.Option { return server.WithClientTrustList(d) },
		"Push": func(d *ua.TrustListDataType) server.Option {
			return server.WithPushManagement(server.PushManagement{TrustList: d})
		},
	} {
		t.Run(role, func(t *testing.T) {
			for _, tt := range revocationCases(t, clientAppURI) {
				t.Run(tt.name, func(t *testing.T) {
					rec := &rejections{}
					_, u := newServerWithoutTrust(t, append(revocationServerOpts(t), server.WithTrustListValidation(tt.opts), server.WithSessionObserver(rec), opt(tt.list))...)
					w, ep := watchAudits(t, u), revocationEndpoint(t, u)
					_, err := dialAs(t, u, ep, tt.peer)
					if tt.want != ua.StatusOK {
						require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
						// OnRejected is told after the response, off the request path.
						var rej server.Rejection
						require.Eventually(t, func() bool {
							var ok bool
							rej, ok = rec.first(server.RejectedOpenSecureChannel)
							return ok
						}, 5*time.Second, 5*time.Millisecond)
						require.Equal(t, tt.want, rej.Status, "the server's own reason")
					} else {
						require.NoError(t, err)
					}
					tt.requireAudits(t, w, ep)
				})
			}
		})
	}
}

// TestRevocation_User: the certificate of an X.509 user identity token, which
// has a trust list and validation options of its own. The client is told
// Bad_IdentityTokenRejected (Part 4 §5.7.3.3).
func TestRevocation_User(t *testing.T) {
	app := conformkit.PKI(t).ECC.Client[testpki.CurveP256]
	for _, tt := range revocationCases(t, "urn:otfabric:user") {
		t.Run(tt.name, func(t *testing.T) {
			_, u := newServerWithoutTrust(t, append(revocationServerOpts(t), server.WithPushManagement(server.PushManagement{
				TrustList:                    &ua.TrustListDataType{TrustedCertificates: [][]byte{app.Cert}},
				UserTokenTrustList:           tt.list,
				UserTokenTrustListValidation: tt.opts,
			}))...)
			w, ep := watchAudits(t, u), revocationEndpoint(t, u)
			_, err := dialAsUser(t, u, ep, app, tt.peer)
			if tt.want != ua.StatusOK {
				require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)
			} else {
				require.NoError(t, err)
			}
			tt.requireAudits(t, w, ep)
		})
	}
}
