// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"log/slog"
	"slices"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// Key usages of application instance certificates (Part 6 §6.2.2 Table 50).
const (
	usageRSA = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
		x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	usageECC  = x509.KeyUsageDigitalSignature
	usageSelf = x509.KeyUsageCertSign
	usageCA   = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
)

var usageBoth = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}

// certUsage are the extensions of a certificate of a test: the keyUsage and
// the extendedKeyUsage and whether each is critical.
type certUsage struct {
	ku      x509.KeyUsage
	kuCrit  bool
	eku     []x509.ExtKeyUsage
	ekuCrit bool
}

// usageCert issues a certificate for key with the uses u: an application
// instance certificate for the ApplicationUri uri, or a CA certificate with an
// empty one. A nil issuer makes it self-signed.
func usageCert(t *testing.T, key crypto.Signer, cn, uri string, u certUsage, issuer *x509.Certificate, issuerKey crypto.Signer) []byte {
	t.Helper()
	tmpl := testpki.CertTemplate(cn, uri)
	tmpl.IsCA = uri == ""
	require.NoError(t, testpki.SetUsage(tmpl, u.ku, u.kuCrit, u.eku, u.ekuCrit))
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer, issuerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	require.NoError(t, err)
	return der
}

// importPath imports one certificate into the TrustList of the
// DefaultApplicationGroup: with AddCertificate or CloseAndUpdate, of push
// management or of a TrustList object of ServeTrustList.
type importPath struct {
	name   string
	server func(t *testing.T, opts ...Option) (s *Server, trusted func() [][]byte)
	call   func(t *testing.T, s *Server, ctx context.Context, cert []byte, trusted [][]byte) ua.StatusCode
}

func importPaths() []importPath {
	push := func(t *testing.T, opts ...Option) (*Server, func() [][]byte) {
		s := newPushServer(t, PushManagement{ApplyImmediately: true}, opts...)
		return s, func() [][]byte { return s.push.groups[groupApplication].trust.Load().data.TrustedCertificates }
	}
	object := func(t *testing.T, opts ...Option) (*Server, func() [][]byte) {
		store := &tlStore{tl: &ua.TrustListDataType{TrustedCertificates: [][]byte{pushPKI(t).ClientCert}}}
		s, _ := newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update,
			Purpose: ua.NewNumericNodeID(0, id.ApplicationCertificateType)})
		for _, o := range opts {
			require.NoError(t, o(s.cfg))
		}
		return s, func() [][]byte { return store.load().TrustedCertificates }
	}
	add := func(t *testing.T, s *Server, ctx context.Context, cert []byte, _ [][]byte) ua.StatusCode {
		_, sc := tlCall(t, s, ctx, mAdd, cert, true)
		return sc
	}
	closeAndUpdate := func(t *testing.T, s *Server, ctx context.Context, cert []byte, trusted [][]byte) ua.StatusCode {
		_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
			SpecifiedLists:      uint32(ua.TrustListMasksTrustedCertificates),
			TrustedCertificates: append(slices.Clone(trusted), cert),
		}))
		return sc
	}
	return []importPath{
		{"push AddCertificate", push, add},
		{"push CloseAndUpdate", push, closeAndUpdate},
		{"TrustList object AddCertificate", object, add},
		{"TrustList object CloseAndUpdate", object, closeAndUpdate},
	}
}

// TestPushImportCertificateUsage: AddCertificate and CloseAndUpdate validate
// the uses of a certificate (Part 12 §7.8.2.5, §7.8.2.6) with the step
// Certificate Usage of Part 4 §6.1.3 Table 100 and the uses of Part 6 §6.2.2
// Table 50. A use that a critical extension makes mandatory is refused with
// Bad_CertificateUseNotAllowed and an AuditCertificateMismatchEventType, and
// the TrustList stays as it was; another one is ignored ("All suppressible
// errors shall be ignored; however, they may be logged as warnings"), audited
// as suppressed and logged. A certificate that is accepted so is accepted by
// the SecureChannel too. A valid import works after a refused one.
func TestPushImportCertificateUsage(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	rsaKey, eccKey := p.StrangerKey, mustECDSA(t, elliptic.P256())
	uri := testpki.ClientAppURI
	cert := func(key crypto.Signer, u certUsage) []byte {
		return usageCert(t, key, "usage", uri, u, nil, nil)
	}
	issued := func(key crypto.Signer, u certUsage) []byte {
		return usageCert(t, key, "usage issued", uri, u, mustParse(t, p.CACert), p.CAKey)
	}
	valid := cert(rsaKey, certUsage{usageRSA | usageSelf, true, usageBoth, false})
	for _, tc := range []struct {
		name       string
		cert       []byte
		ca         bool // the CA is trusted
		want       ua.StatusCode
		suppressed bool
	}{
		{"RSA self-signed", valid, false, ua.StatusOK, false},
		{"RSA self-signed without keyCertSign, critical", cert(rsaKey, certUsage{usageRSA, true, usageBoth, false}), false, ua.StatusBadCertificateUseNotAllowed, false},
		{"RSA self-signed without keyCertSign, not critical", cert(rsaKey, certUsage{usageRSA, false, usageBoth, false}), false, ua.StatusOK, true},
		{"RSA without keyUsage", cert(rsaKey, certUsage{0, false, usageBoth, false}), false, ua.StatusOK, true},
		{"RSA codeSigning, critical", cert(rsaKey, certUsage{usageRSA | usageSelf, true, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, true}), false, ua.StatusBadCertificateUseNotAllowed, false},
		{"RSA issued", issued(rsaKey, certUsage{usageRSA, true, usageBoth, false}), true, ua.StatusOK, false},
		{"RSA issued without keyEncipherment, critical", issued(rsaKey, certUsage{usageRSA &^ x509.KeyUsageKeyEncipherment, true, usageBoth, false}), true, ua.StatusBadCertificateUseNotAllowed, false},
		{"ECC self-signed", cert(eccKey, certUsage{usageECC | usageSelf, true, nil, false}), false, ua.StatusOK, false},
		{"ECC self-signed without digitalSignature, critical", cert(eccKey, certUsage{usageSelf, true, nil, false}), false, ua.StatusBadCertificateUseNotAllowed, false},
		{"ECC issued", issued(eccKey, certUsage{usageECC, true, nil, false}), true, ua.StatusOK, false},
	} {
		for _, path := range importPaths() {
			t.Run(tc.name+"/"+path.name, func(t *testing.T) {
				var log bytes.Buffer
				s, trusted := path.server(t, SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))
				_, audits := auditHistory(t, s)
				ctx, _ := adminCtx(s)
				if tc.ca {
					// "CA Certificates and their CRLs shall be managed with the
					// Write Method" (Part 12 §7.8.2.6).
					_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
						SpecifiedLists:      uint32(ua.TrustListMasksTrustedCertificates),
						TrustedCertificates: append(slices.Clone(trusted()), p.CACert),
					}))
					require.Equal(t, ua.StatusOK, sc)
				}
				before := slices.Clone(trusted())

				require.Equal(t, tc.want, path.call(t, s, ctx, tc.cert, before))
				mismatch := audits(id.AuditCertificateMismatchEventType)
				switch {
				case tc.want != ua.StatusOK:
					require.Equal(t, before, trusted(), "a refused import changes nothing")
					require.Len(t, mismatch, 1)
					require.Equal(t, false, fieldOf(mismatch[0], "Status"))
					require.Equal(t, ua.StatusBadCertificateUseNotAllowed, fieldOf(mismatch[0], "StatusCodeId"))
					// A valid import after the refused one.
					require.Equal(t, ua.StatusOK, path.call(t, s, ctx, valid, before))
					require.Contains(t, trusted(), valid)
				case tc.suppressed:
					require.Contains(t, trusted(), tc.cert)
					require.Len(t, mismatch, 1)
					require.Equal(t, true, fieldOf(mismatch[0], "Status"))
					require.Contains(t, log.String(), "certificate management ignored a suppressible error of a certificate")
					require.Contains(t, log.String(), "BadCertificateUseNotAllowed")
					if s.push != nil {
						require.NoError(t, s.push.validateClient(tc.cert), "the SecureChannel accepts what the import accepted")
					}
				default:
					require.Contains(t, trusted(), tc.cert)
					require.Empty(t, mismatch)
					require.NotContains(t, log.String(), "BadCertificateUseNotAllowed")
				}
			})
		}
	}
}

// TestPushImportUsageWithoutAuditing: the errors that an import ignores are
// logged at Warn also with auditing off.
func TestPushImportUsageWithoutAuditing(t *testing.T) {
	p := pushPKI(t)
	var log bytes.Buffer
	s := newPushServer(t, PushManagement{ApplyImmediately: true}, SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))
	ctx, _ := adminCtx(s)
	cert := usageCert(t, p.StrangerKey, "usage", testpki.ClientAppURI, certUsage{usageRSA, false, usageBoth, false}, nil, nil)
	_, sc := tlCall(t, s, ctx, mAdd, cert, true)
	require.Equal(t, ua.StatusOK, sc)
	require.Contains(t, log.String(), "level=WARN msg=\"certificate management ignored a suppressible error of a certificate\"")
	require.Contains(t, log.String(), "lacks keyCertSign")
}

// TestPushImportUsageTransaction: a CloseAndUpdate refused for the use of a
// certificate discards the new TrustList ("If any errors occur, the new
// TrustList shall be discarded", Part 12 §7.8.2.5): the active TrustList that
// readers get and the one staged before in the transaction stay, and
// ApplyChanges applies the staged one.
func TestPushImportUsageTransaction(t *testing.T) {
	p := pushPKI(t)
	s := newPushServer(t, PushManagement{})
	ctx, _ := adminCtx(s)
	g := s.push.groups[groupApplication]
	active := g.trust.Load()
	good := usageCert(t, p.StrangerKey, "good", testpki.ClientAppURI, certUsage{usageRSA | usageSelf, true, usageBoth, false}, nil, nil)
	bad := usageCert(t, p.StrangerKey, "bad", testpki.ClientAppURI, certUsage{usageRSA, true, usageBoth, false}, nil, nil)
	list := func(cert []byte) []byte {
		return encodeTL(t, &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksTrustedCertificates),
			TrustedCertificates: append(slices.Clone(active.data.TrustedCertificates), cert)})
	}

	out, sc := writeTrustList(t, s, ctx, list(good))
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, true, out[0].Value(), "ApplyChangesRequired")
	staged := s.push.tx.trust[groupApplication]
	require.Contains(t, staged.data.TrustedCertificates, good)

	_, sc = writeTrustList(t, s, ctx, list(bad))
	require.Equal(t, ua.StatusBadCertificateUseNotAllowed, sc)
	require.Same(t, staged, s.push.tx.trust[groupApplication], "the staged TrustList stays")
	require.Same(t, active, g.trust.Load(), "the active TrustList stays")
	// The handle is closed; a reader of another session reads the active
	// TrustList ("Any Clients that read the TrustList before ApplyChanges is
	// called will receive the existing TrustList").
	other, _ := adminCtx(s)
	out, sc = tlCall(t, s, other, mOpen, byte(fileModeRead))
	require.Equal(t, ua.StatusOK, sc)
	reader := out[0].Value().(uint32)
	out, sc = tlCall(t, s, other, mRead, reader, int32(1<<20))
	require.Equal(t, ua.StatusOK, sc)
	read, sc := decodeTrustList(out[0].Value().([]byte))
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, active.data.TrustedCertificates, read.TrustedCertificates)
	_, sc = tlCall(t, s, other, mClose, reader)
	require.Equal(t, ua.StatusOK, sc)

	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	require.Contains(t, g.trust.Load().data.TrustedCertificates, good)
	require.NotContains(t, g.trust.Load().data.TrustedCertificates, bad)

	// AddCertificate refused: no transaction is started.
	require.Nil(t, s.push.tx)
	_, sc = tlCall(t, s, ctx, mAdd, bad, true)
	require.Equal(t, ua.StatusBadCertificateUseNotAllowed, sc)
	require.Nil(t, s.push.tx)
}

// TestPushImportCAUsage: the CA certificates of a TrustList are validated as
// CA certificates (Part 6 §6.2.4 Table 52 with RFC 5280): keyCertSign, also of
// a keyUsage that is not critical (RFC 5280 §6.1.4 (n)), and cRLSign; an
// issuer in the chain of another certificate is refused with
// Bad_CertificateIssuerUseNotAllowed. AddCertificate takes no CA certificate.
func TestPushImportCAUsage(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	root := mustParse(t, p.CACert)
	interKey, leafKey := mustECDSA(t, elliptic.P256()), mustECDSA(t, elliptic.P256())
	ca := func(u certUsage) []byte { return usageCert(t, interKey, "intermediate", "", u, root, p.CAKey) }
	for _, tc := range []struct {
		name  string
		inter []byte
		want  ua.StatusCode
	}{
		{"CA", ca(certUsage{usageCA, true, nil, false}), ua.StatusOK},
		{"CA without cRLSign, not critical", ca(certUsage{x509.KeyUsageCertSign, false, nil, false}), ua.StatusOK},
		{"CA without cRLSign, critical", ca(certUsage{x509.KeyUsageCertSign, true, nil, false}), ua.StatusBadCertificateIssuerUseNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newPushServer(t, PushManagement{ApplyImmediately: true})
			ctx, _ := adminCtx(s)
			leaf := usageCert(t, leafKey, "leaf", testpki.ClientAppURI, certUsage{usageECC, true, nil, false}, mustParse(t, tc.inter), interKey)
			_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
				SpecifiedLists:      uint32(ua.TrustListMasksTrustedCertificates | ua.TrustListMasksIssuerCertificates),
				TrustedCertificates: [][]byte{p.CACert, leaf},
				IssuerCertificates:  [][]byte{tc.inter},
			}))
			require.Equal(t, tc.want, sc)
		})
	}

	// A CA certificate of the list itself.
	s := newPushServer(t, PushManagement{ApplyImmediately: true})
	ctx, _ := adminCtx(s)
	noCertSign := ca(certUsage{x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, false, nil, false})
	_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksTrustedCertificates | ua.TrustListMasksIssuerCertificates),
		TrustedCertificates: [][]byte{p.CACert},
		IssuerCertificates:  [][]byte{noCertSign},
	}))
	require.Equal(t, ua.StatusBadCertificateUseNotAllowed, sc)
	_, sc = tlCall(t, s, ctx, mAdd, ca(certUsage{usageCA, true, nil, false}), true)
	require.Equal(t, ua.StatusBadCertificateInvalid, sc)
}

// TestPushUpdateCertificateUsage: UpdateCertificate validates the new
// certificate of the server as that of a Server (Part 12 §7.10.5, Part 6
// §6.2.2 Table 50: "the extendedKeyUsage shall specify serverAuth for
// Servers"), the use a critical extension makes mandatory refused and the
// other ignored.
func TestPushUpdateCertificateUsage(t *testing.T) {
	p := pushPKI(t)
	srv := p.ServerCertX509
	for _, tc := range []struct {
		name string
		u    certUsage
		want ua.StatusCode
	}{
		{"serverAuth", certUsage{usageRSA | usageSelf, true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true}, ua.StatusOK},
		{"clientAuth, not critical", certUsage{usageRSA | usageSelf, true, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false}, ua.StatusOK},
		{"clientAuth, critical", certUsage{usageRSA | usageSelf, true, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, true}, ua.StatusBadCertificateUseNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newPushServer(t, PushManagement{})
			s.cfg.applicationURI = srv.URIs[0].String()
			_, audits := auditHistory(t, s)
			ctx, _ := adminCtx(s)
			cert := usageCert(t, p.ServerKey, "server", srv.URIs[0].String(), tc.u, nil, nil)
			trustCerts(t, s, ctx, cert) // a client certificate may have clientAuth only
			_, sc := pushCall(t, s, ctx, scObj, mUpdate, defaultGroup, rsaType, cert, [][]byte{}, "", []byte{})
			require.Equal(t, tc.want, sc)
			mismatch := audits(id.AuditCertificateMismatchEventType)
			if tc.u.eku[0] == x509.ExtKeyUsageServerAuth {
				require.Empty(t, mismatch)
				return
			}
			require.Len(t, mismatch, 1)
			require.Equal(t, tc.want == ua.StatusOK, fieldOf(mismatch[0], "Status"))
		})
	}
}

// TestPushUserImportUsage: the validation rules of the TrustList of a group
// whose Purpose is not ApplicationCertificateType "are not defined by this
// specification" (Part 12 §7.8.2.5), and Part 6 §6.2.3 Table 51 has no
// keyUsage: a user certificate is imported whatever its uses.
func TestPushUserImportUsage(t *testing.T) {
	p := pushPKI(t)
	s := newPushServer(t, PushManagement{})
	ctx, _ := adminCtx(s)
	user := usageCert(t, p.UserKey, "user", "urn:otfabric:conformance:user", certUsage{x509.KeyUsageKeyAgreement, true, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, true}, nil, nil)
	trustIn(t, s, ctx, groupUserToken, user)
}
