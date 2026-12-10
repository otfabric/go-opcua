// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// issuedByCA returns a certificate of the CA for the key and the
// ApplicationUri of the server.
func issuedByCA(t *testing.T, p *testpki.PKI) []byte {
	t.Helper()
	ca, err := x509.ParseCertificate(p.CACert)
	require.NoError(t, err)
	der, err := testpki.IssueFromCSR(reqURI(t, p), ca, p.CAKey)
	require.NoError(t, err)
	return der
}

// auditMessage is the text of the Message of an event.
func auditMessage(ev *HistoricalEvent) string {
	return fieldOf(ev, "Message").(*ua.LocalizedText).Text
}

// TestPushApplyChangesValidates: "When ApplyChanges is called the Server
// verifies that all the changes are consistent and can be applied without
// errors. If any errors are found then all changes are discarded" (Part 12
// §7.10.2): a certificate that UpdateCertificate took is validated with the
// trust list that is applied with it.
//
// Regression: it was validated by UpdateCertificate only, with the trust list
// of the transaction at that time.
func TestPushApplyChangesValidates(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	ca, err := x509.ParseCertificate(p.CACert)
	require.NoError(t, err)
	issued := issuedByCA(t, p)
	leaf, err := x509.ParseCertificate(issued)
	require.NoError(t, err)
	https := reissue(t, p.ServerCert, p.ServerKey, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, s *Server, ctx context.Context)
		want   ua.StatusCode
		audit  uint32
	}{
		{"issuer removed", func(t *testing.T, s *Server, ctx context.Context) {
			_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
				SpecifiedLists:      uint32(ua.TrustListMasksTrustedCertificates),
				TrustedCertificates: [][]byte{p.ClientCert}}))
			require.Equal(t, ua.StatusOK, sc)
		}, ua.StatusBadCertificateChainIncomplete, id.AuditCertificateInvalidEventType},
		{"issuer not trusted", func(t *testing.T, s *Server, ctx context.Context) {
			_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
				SpecifiedLists:     uint32(ua.TrustListMasksTrustedCertificates | ua.TrustListMasksIssuerCertificates),
				IssuerCertificates: [][]byte{p.CACert}}))
			require.Equal(t, ua.StatusOK, sc)
		}, ua.StatusBadCertificateUntrusted, id.AuditCertificateUntrustedEventType},
		{"revoked", func(t *testing.T, s *Server, ctx context.Context) {
			_, sc := writeTrustList(t, s, ctx, encodeTL(t, &ua.TrustListDataType{
				SpecifiedLists: uint32(ua.TrustListMasksTrustedCrls),
				TrustedCrls:    [][]byte{testCRL(t, ca, p.CAKey, leaf.SerialNumber)}}))
			require.Equal(t, ua.StatusOK, sc)
		}, ua.StatusBadCertificateRevoked, id.AuditCertificateRevokedEventType},
		{"another certificate added", func(t *testing.T, s *Server, ctx context.Context) {
			trustCerts(t, s, ctx, p.StrangerCert)
		}, ua.StatusOK, 0},
		{"no change", func(*testing.T, *Server, context.Context) {}, ua.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newPushServer(t, PushManagement{})
			_, audits := auditHistory(t, s)
			ctx, _ := adminCtx(s)
			trustCerts(t, s, ctx, p.CACert)
			_, sc := pushCall(t, s, ctx, scObj, mUpdate, defaultGroup, rsaType, issued, [][]byte{}, "", []byte{})
			require.Equal(t, ua.StatusOK, sc)
			// The rules of other Purposes are not defined (§7.10.5).
			_, sc = pushCall(t, s, ctx, scObj, mUpdate, httpsGroup, httpsType, https, [][]byte{}, "", []byte{})
			require.Equal(t, ua.StatusOK, sc)
			tc.change(t, s, ctx)
			before := s.TrustList()
			audits(tc.audit) // what UpdateCertificate suppressed
			audits(id.TrustListUpdatedAuditEventType)
			_, sc = pushCall(t, s, ctx, scObj, mApply)
			require.Equal(t, tc.want, sc)
			require.Nil(t, s.push.tx, "the transaction has ended")
			require.Equal(t, tc.want, s.push.diagnostics().result)
			cert, _ := s.cfg.primaryIdentity()
			if tc.want == ua.StatusOK {
				require.Equal(t, issued, cert)
				require.Equal(t, https, s.HTTPSCertificate())
				require.Len(t, audits(id.CertificateUpdatedAuditEventType), 2)
				require.Len(t, audits(id.TrustListUpdatedAuditEventType), 1)
				return
			}
			require.Equal(t, p.ServerCert, cert)
			require.Equal(t, p.ServerCert, s.HTTPSCertificate())
			require.Equal(t, before, s.TrustList())
			errs := s.push.diagnostics().errs
			require.Len(t, errs, 1)
			require.True(t, errs[0].TargetID.Equal(defaultGroup), "§7.10.18")
			require.Equal(t, tc.want, errs[0].Error)
			require.Contains(t, errs[0].Message.Text, leaf.Subject.String())
			evs := audits(tc.audit)
			require.Len(t, evs, 1)
			require.Equal(t, tc.want, fieldOf(evs[0], "StatusCodeId"))
			require.Equal(t, issued, fieldOf(evs[0], "Certificate"))
			require.Empty(t, audits(id.CertificateUpdatedAuditEventType), "§7.10.27: no Event if the Method call fails")
			require.Empty(t, audits(id.TrustListUpdatedAuditEventType))
		})
	}
}

// TestPushAudit_UpdateCertificate: CertificateUpdateRequestedAuditEventType is
// "raised when the UpdateCertificate Method is called. If a PrivateKey was one
// of the InputArguments then that argument is set to NULL" (Part 12 §7.10.26),
// and CertificateUpdatedAuditEventType "when a Certificate is actually changed
// as a result of a Method call" (§7.10.27).
func TestPushAudit_UpdateCertificate(t *testing.T) {
	p := pushPKI(t)
	good := reissue(t, p.ServerCert, p.ServerKey, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(p.ServerKey)})
	s := newPushServer(t, PushManagement{})
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	trustCerts(t, s, ctx, good)
	args := []any{defaultGroup, rsaType, good, [][]byte{}, "PEM", key}
	_, sc := pushCall(t, s, ctx, scObj, mUpdate, args...)
	require.Equal(t, ua.StatusOK, sc)
	evs := audits(id.CertificateUpdateRequestedAuditEventType)
	require.Len(t, evs, 1)
	ev := evs[0]
	require.Equal(t, true, fieldOf(ev, "Status"))
	require.Equal(t, ua.StatusOK, fieldOf(ev, "StatusCodeId"))
	require.True(t, fieldOf(ev, "SourceNode").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, scObj)))
	require.Equal(t, "Attribute/Call", fieldOf(ev, "SourceName"), "Part 5 §6.4.27")
	require.Equal(t, "UpdateCertificate of ServerConfiguration", auditMessage(ev))
	require.True(t, fieldOf(ev, "MethodId").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, mUpdate)))
	in := fieldOf(ev, "InputArguments").([]*ua.Variant)
	require.Len(t, in, 6)
	require.Equal(t, good, in[2].Value())
	require.Equal(t, "PEM", in[4].Value())
	require.Nil(t, in[5].Value(), "the PrivateKey")
	require.Equal(t, true, fieldOf(ev, "OutputArguments").([]*ua.Variant)[0].Value())
	require.Empty(t, audits(id.CertificateUpdatedAuditEventType), "nothing has changed yet")

	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	evs = audits(id.CertificateUpdatedAuditEventType)
	require.Len(t, evs, 1)
	require.True(t, fieldOf(evs[0], "MethodId").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, mApply)))
	require.True(t, fieldOf(evs[0], "SourceNode").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, scObj)))
	require.True(t, fieldOf(evs[0], "CertificateGroup").(*ua.NodeID).Equal(defaultGroup))
	require.True(t, fieldOf(evs[0], "CertificateType").(*ua.NodeID).Equal(rsaType))
	require.Contains(t, auditMessage(evs[0]), "DefaultApplicationGroup")
	require.Len(t, audits(id.TrustListUpdatedAuditEventType), 1)

	// The certificate that is in use already is not a change.
	_, sc = pushCall(t, s, ctx, scObj, mUpdate, args...)
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	require.Len(t, audits(id.CertificateUpdateRequestedAuditEventType), 1)
	require.Empty(t, audits(id.CertificateUpdatedAuditEventType))

	// A call that is refused, also for the rights of the caller.
	user, _ := pushCallerCtx(s, ua.MessageSecurityModeSignAndEncrypt, ua.RoleAuthenticatedUser.NodeID())
	_, sc = pushCall(t, s, user, scObj, mUpdate, args...)
	require.Equal(t, ua.StatusBadUserAccessDenied, sc)
	evs = audits(id.CertificateUpdateRequestedAuditEventType)
	require.Len(t, evs, 1)
	require.Equal(t, false, fieldOf(evs[0], "Status"))
	require.Equal(t, ua.StatusBadUserAccessDenied, fieldOf(evs[0], "StatusCodeId"))
	require.Nil(t, fieldOf(evs[0], "InputArguments").([]*ua.Variant)[5].Value())

	// The other certificates: a new one, and one that is deleted.
	for _, call := range []func() ua.StatusCode{
		func() ua.StatusCode {
			_, sc := pushCall(t, s, ctx, scObj, mUpdate, httpsGroup, httpsType, good, [][]byte{}, "PEM", key)
			return sc
		},
		func() ua.StatusCode {
			_, sc := pushCall(t, s, ctx, scObj, mDelete, httpsGroup, httpsType)
			return sc
		},
	} {
		require.Equal(t, ua.StatusOK, call())
		_, sc = pushCall(t, s, ctx, scObj, mApply)
		require.Equal(t, ua.StatusOK, sc)
		evs = audits(id.CertificateUpdatedAuditEventType)
		require.Len(t, evs, 1)
		require.True(t, fieldOf(evs[0], "CertificateGroup").(*ua.NodeID).Equal(httpsGroup))
		require.True(t, fieldOf(evs[0], "CertificateType").(*ua.NodeID).Equal(httpsType))
	}
	require.Len(t, audits(id.CertificateUpdateRequestedAuditEventType), 1)

	// Without auditing there is nothing.
	s.SetAuditing(false)
	_, sc = pushCall(t, s, ctx, scObj, mUpdate, args...)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, audits(id.CertificateUpdateRequestedAuditEventType))
}

// TestPushAudit_ApplyImmediately: the events of changes that need no
// ApplyChanges are those of the Method that made them.
func TestPushAudit_ApplyImmediately(t *testing.T) {
	p := pushPKI(t)
	good := reissue(t, p.ServerCert, p.ServerKey, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	require.Empty(t, pushReportOf(context.Background()).certs, "a context without a call")
	s := newPushServer(t, PushManagement{ApplyImmediately: true})
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	method := func(ev *HistoricalEvent) uint32 { return fieldOf(ev, "MethodId").(*ua.NodeID).IntID() }

	_, sc := tlCall(t, s, ctx, mAdd, good, true)
	require.Equal(t, ua.StatusOK, sc)
	evs := audits(id.TrustListUpdatedAuditEventType)
	require.Len(t, evs, 1)
	require.Equal(t, uint32(mAdd), method(evs[0]))
	require.True(t, fieldOf(evs[0], "SourceNode").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, tlObj)))
	require.True(t, fieldOf(evs[0], "TrustListId").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, tlObj)))
	_, sc = pushCall(t, s, ctx, scObj, mUpdate, defaultGroup, rsaType, good, [][]byte{}, "", []byte{})
	require.Equal(t, ua.StatusOK, sc)
	require.Len(t, audits(id.CertificateUpdateRequestedAuditEventType), 1)
	evs = audits(id.CertificateUpdatedAuditEventType)
	require.Len(t, evs, 1)
	require.Equal(t, uint32(mUpdate), method(evs[0]))

	// ResetToServerDefaults puts back what it changes.
	_, sc = pushCall(t, s, ctx, scObj, id.ServerConfigurationResetToServerDefaults)
	require.Equal(t, ua.StatusOK, sc)
	evs = audits(id.CertificateUpdatedAuditEventType)
	require.Len(t, evs, 1)
	require.Equal(t, uint32(id.ServerConfigurationResetToServerDefaults), method(evs[0]))
	evs = audits(id.TrustListUpdatedAuditEventType)
	require.Len(t, evs, 1)
	require.True(t, fieldOf(evs[0], "TrustListId").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, tlObj)))
	_, sc = pushCall(t, s, ctx, scObj, id.ServerConfigurationResetToServerDefaults)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, audits(id.CertificateUpdatedAuditEventType))
	require.Empty(t, audits(id.TrustListUpdatedAuditEventType))
}

// TestPushAudit_Methods: the calls of the Methods that modify the state of the
// server "shall generate an audit Event of type AuditUpdateMethodEventType or
// subtypes of it", "for both successful and failed service invocations" (Part 4
// §6.5.9).
func TestPushAudit_Methods(t *testing.T) {
	t.Parallel()
	s := newPushServer(t, PushManagement{})
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	call := func(ctx context.Context, method uint32, want ua.StatusCode, args ...any) {
		t.Helper()
		_, sc := pushCall(t, s, ctx, scObj, method, args...)
		require.Equal(t, want, sc)
		evs := audits(id.AuditUpdateMethodEventType)
		require.Len(t, evs, 1)
		require.Equal(t, method, fieldOf(evs[0], "MethodId").(*ua.NodeID).IntID())
		require.True(t, fieldOf(evs[0], "SourceNode").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, scObj)))
		require.Equal(t, want, fieldOf(evs[0], "StatusCodeId"))
		require.Equal(t, want == ua.StatusOK, fieldOf(evs[0], "Status"))
		require.Len(t, fieldOf(evs[0], "InputArguments"), len(args))
	}
	selfSigned := []any{defaultGroup, rsaType, "", []string{"localhost"}, []string{}, uint16(2), uint16(0)}
	call(ctx, id.ServerConfigurationCreateSelfSignedCertificate, ua.StatusBadInvalidState, selfSigned...)
	call(ctx, id.ServerConfigurationDeleteCertificate, ua.StatusOK, defaultGroup, rsaType)
	call(ctx, id.ServerConfigurationDeleteCertificate, ua.StatusBadInvalidState, defaultGroup, rsaType)
	call(ctx, id.ServerConfigurationCreateSelfSignedCertificate, ua.StatusOK, selfSigned...)
	call(ctx, mCancel, ua.StatusOK)
	call(ctx, mCancel, ua.StatusBadNothingToDo)
	call(ctx, mApply, ua.StatusBadNothingToDo)
	call(ctx, mReset, ua.StatusOK)
	call(context.Background(), mReset, ua.StatusBadUserAccessDenied)

	// With the event of what changed there is one, a subtype.
	call(ctx, id.ServerConfigurationDeleteCertificate, ua.StatusOK, defaultGroup, rsaType)
	call(ctx, id.ServerConfigurationCreateSelfSignedCertificate, ua.StatusOK, selfSigned...)
	_, sc := pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	require.Len(t, audits(id.CertificateUpdatedAuditEventType), 1)
	require.Empty(t, audits(id.AuditUpdateMethodEventType))

	// The Methods that read do not generate any.
	_, sc = pushCall(t, s, ctx, scObj, id.ServerConfigurationGetRejectedList)
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, ctx, scObj, mCSR, defaultGroup, rsaType, "", true, make([]byte, 32))
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, audits(id.AuditUpdateMethodEventType))
}

// TestPushAudit_TrustList: TrustListUpdateRequestedAuditEventType is "raised
// when CloseAndUpdate, AddCertificate or RemoveCertificate Method on a
// TrustListType Object is called" (Part 12 §7.8.2.12),
// TrustListUpdatedAuditEventType "when a TrustList is successfully changed"
// (§7.8.2.13).
func TestPushAudit_TrustList(t *testing.T) {
	p := pushPKI(t)
	s := newPushServer(t, PushManagement{})
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	requested := func(method uint32, sc ua.StatusCode) {
		t.Helper()
		evs := audits(id.TrustListUpdateRequestedAuditEventType)
		require.Len(t, evs, 1)
		require.Equal(t, method, fieldOf(evs[0], "MethodId").(*ua.NodeID).IntID())
		require.Equal(t, sc, fieldOf(evs[0], "StatusCodeId"))
		require.Equal(t, sc == ua.StatusOK, fieldOf(evs[0], "Status"))
		require.True(t, fieldOf(evs[0], "SourceNode").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, tlObj)))
	}
	_, sc := tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)
	requested(mAdd, ua.StatusOK)
	_, sc = tlCall(t, s, ctx, mAdd, []byte{1}, true)
	require.Equal(t, ua.StatusBadCertificateInvalid, sc)
	requested(mAdd, sc)
	_, sc = tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint(p.StrangerCert)), true)
	require.Equal(t, ua.StatusBadTransactionPending, sc)
	requested(mRemove, sc)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	require.Len(t, audits(id.TrustListUpdatedAuditEventType), 1)
	_, sc = tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint(p.StrangerCert)), true)
	require.Equal(t, ua.StatusOK, sc)
	requested(mRemove, ua.StatusOK)
	_, sc = tlCall(t, s, ctx, mCloseUpd, uint32(99))
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	requested(mCloseUpd, sc)
	_, sc = writeTrustList(t, s, ctx, encodeTL(t, emptyTrustListData()))
	require.Equal(t, ua.StatusOK, sc)
	requested(mCloseUpd, ua.StatusOK)
	// The other Methods of the TrustList do not change it.
	out, sc := tlCall(t, s, ctx, mOpen, byte(1))
	require.Equal(t, ua.StatusOK, sc)
	_, sc = tlCall(t, s, ctx, mClose, out[0].Value())
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, audits(id.TrustListUpdateRequestedAuditEventType))
	// Those that write the file are Part 4 §6.5.9: the Open and the Write of
	// writeTrustList, not the Open and the Close of a reader.
	var written []uint32
	for _, ev := range audits(id.AuditUpdateMethodEventType) {
		if n := fieldOf(ev, "MethodId").(*ua.NodeID).IntID(); n != mApply {
			written = append(written, n)
		}
		for _, v := range fieldOf(ev, "InputArguments").([]*ua.Variant) {
			_, content := v.Value().([]byte)
			require.False(t, content, "the content of the file")
		}
	}
	require.Equal(t, []uint32{mOpen, mWrite}, written)

	require.Empty(t, audits(id.TrustListUpdatedAuditEventType))
	trustIn(t, s, ctx, groupUserToken, p.StrangerCert)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	evs := audits(id.TrustListUpdatedAuditEventType)
	require.Len(t, evs, 2)
	var lists []string
	for _, ev := range evs {
		require.Equal(t, uint32(mApply), fieldOf(ev, "MethodId").(*ua.NodeID).IntID())
		require.True(t, fieldOf(ev, "SourceNode").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, scObj)))
		lists = append(lists, fieldOf(ev, "TrustListId").(*ua.NodeID).String())
	}
	require.ElementsMatch(t, []string{
		ua.NewNumericNodeID(0, tlObj).String(),
		ua.NewNumericNodeID(0, id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustList).String(),
	}, lists)
}

// TestPushAudit_Certificates: the AuditCertificateEventType events of
// UpdateCertificate: "Certificate is any certificate validated by a Server that
// encountered a validation issue" (Part 5 §6.4.12), and "Suppressed validation
// errors are always reported via auditing" (Part 4 §6.1.3).
func TestPushAudit_Certificates(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	ca, err := x509.ParseCertificate(p.CACert)
	require.NoError(t, err)
	now := time.Now()
	good := reissue(t, p.ServerCert, p.ServerKey, now.Add(-time.Hour), now.Add(time.Hour))
	expired := reissue(t, p.ServerCert, p.ServerKey, now.Add(-2*time.Hour), now.Add(-time.Hour))
	issued := issuedByCA(t, p)
	noURI := func() []byte {
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "s"}}, p.ServerKey)
		require.NoError(t, err)
		der, err := testpki.IssueFromCSR(csr, ca, p.CAKey)
		require.NoError(t, err)
		return der
	}()
	// A certificate of a CA that has expired.
	srv, err := x509.ParseCertificate(p.ServerCert)
	require.NoError(t, err)
	old := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "old CA"}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	oldCA := issueCert(t, old, old, &p.CAKey.PublicKey, p.CAKey)
	ofOld := issueCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "s"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		URIs:     []*url.URL{srv.URIs[0]},
	}, old, &p.ServerKey.PublicKey, p.CAKey)

	for _, tc := range []struct {
		name    string
		trust   [][]byte
		group   *ua.NodeID
		typ     *ua.NodeID
		cert    []byte
		want    ua.StatusCode
		event   uint32
		status  ua.StatusCode // of the event
		invalid any
	}{
		{"accepted", [][]byte{good}, defaultGroup, rsaType, good, ua.StatusOK, 0, 0, nil},
		{"junk", nil, defaultGroup, rsaType, []byte{0x30, 0}, ua.StatusBadCertificateInvalid, id.AuditCertificateInvalidEventType, ua.StatusBadCertificateInvalid, nil},
		{"ApplicationUri", nil, defaultGroup, rsaType, noURI, ua.StatusBadCertificateURIInvalid, id.AuditCertificateDataMismatchEventType, ua.StatusBadCertificateURIInvalid, srv.URIs[0].String()},
		{"untrusted", nil, defaultGroup, rsaType, good, ua.StatusBadCertificateUntrusted, id.AuditCertificateUntrustedEventType, ua.StatusBadCertificateUntrusted, nil},
		{"expired and untrusted", nil, defaultGroup, rsaType, expired, ua.StatusBadCertificateUntrusted, id.AuditCertificateUntrustedEventType, ua.StatusBadCertificateUntrusted, nil},
		{"HTTPS, expired", nil, httpsGroup, httpsType, expired, ua.StatusBadCertificateTimeInvalid, id.AuditCertificateExpiredEventType, ua.StatusBadCertificateTimeInvalid, nil},
		{"suppressed: expired", [][]byte{expired}, defaultGroup, rsaType, expired, ua.StatusOK, id.AuditCertificateExpiredEventType, ua.StatusBadCertificateTimeInvalid, nil},
		{"suppressed: no revocation list", [][]byte{p.CACert}, defaultGroup, rsaType, issued, ua.StatusOK, id.AuditCertificateRevokedEventType, ua.StatusBadCertificateRevocationUnknown, nil},
		{"suppressed: expired issuer", [][]byte{oldCA}, defaultGroup, rsaType, ofOld, ua.StatusOK, id.AuditCertificateExpiredEventType, ua.StatusBadCertificateIssuerTimeInvalid, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newPushServer(t, PushManagement{})
			s.cfg.applicationURI = srv.URIs[0].String()
			_, audits := auditHistory(t, s)
			ctx, _ := adminCtx(s)
			trustCerts(t, s, ctx, tc.trust...)
			if tc.event != 0 {
				audits(tc.event) // what CloseAndUpdate suppressed
			}
			_, sc := pushCall(t, s, ctx, scObj, mUpdate, tc.group, tc.typ, tc.cert, [][]byte{}, "", []byte{})
			require.Equal(t, tc.want, sc)
			reqs := audits(id.CertificateUpdateRequestedAuditEventType)
			require.Len(t, reqs, 1)
			if tc.event == 0 {
				for _, typ := range []uint32{id.AuditCertificateExpiredEventType, id.AuditCertificateInvalidEventType,
					id.AuditCertificateUntrustedEventType, id.AuditCertificateRevokedEventType} {
					require.Empty(t, audits(typ))
				}
				return
			}
			evs := audits(tc.event)
			require.Len(t, evs, 1)
			require.Equal(t, tc.status, fieldOf(evs[0], "StatusCodeId"))
			require.Equal(t, tc.want == ua.StatusOK, fieldOf(evs[0], "Status"))
			require.Equal(t, tc.cert, fieldOf(evs[0], "Certificate"))
			require.Equal(t, tc.invalid, fieldOf(evs[0], "InvalidUri"))
			// "The Service audit event in its message text shall include the
			// audit EventId of the AuditCertificateEventType" (Part 4 §6.1.3).
			if tc.want != ua.StatusOK {
				require.Contains(t, auditMessage(reqs[0]), hex.EncodeToString(evs[0].EventID()))
			}
		})
	}
}

func issueCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	require.NoError(t, err)
	return der
}

// TestServeTrustList_Audit: the events of Part 12 §7.8.2.12 and §7.8.2.13 for
// the TrustList objects of an application.
func TestServeTrustList_Audit(t *testing.T) {
	p := pushPKI(t)
	store := &tlStore{tl: &ua.TrustListDataType{}}
	s, _ := newTrustListServer(t, TrustListConfig{Load: store.load, Update: store.update})
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	requested := func(name string, sc ua.StatusCode) {
		t.Helper()
		evs := audits(id.TrustListUpdateRequestedAuditEventType)
		require.Len(t, evs, 1)
		require.Equal(t, "Attribute/Call", fieldOf(evs[0], "SourceName"))
		require.Contains(t, auditMessage(evs[0]), name+" of TrustList")
		require.Equal(t, sc, fieldOf(evs[0], "StatusCodeId"))
		updated := audits(id.TrustListUpdatedAuditEventType)
		if sc != ua.StatusOK {
			require.Empty(t, updated)
			return
		}
		require.Len(t, updated, 1)
		require.True(t, fieldOf(updated[0], "TrustListId").(*ua.NodeID).Equal(ua.NewNumericNodeID(0, tlObj)))
	}
	_, sc := tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)
	requested("AddCertificate", sc)
	_, sc = tlCall(t, s, ctx, mRemove, "00", true)
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	requested("RemoveCertificate", sc)
	_, sc = writeTrustList(t, s, ctx, encodeTL(t, emptyTrustListData()))
	require.Equal(t, ua.StatusOK, sc)
	requested("CloseAndUpdate", sc)
	require.Len(t, audits(id.AuditUpdateMethodEventType), 2, "the Open and the Write")
	_, sc = tlCall(t, s, context.Background(), mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusBadUserAccessDenied, sc)
	requested("AddCertificate", sc)
	s.SetAuditing(false)
	_, sc = tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, audits(id.TrustListUpdateRequestedAuditEventType))
}

// TestUserCertificateAudit: the certificate of an X.509 user identity token
// that is refused before the validator sees it has an AuditCertificateEventType
// event too (Part 4 §6.5.6; Part 5 §6.4.12: "i.e. users, applications").
//
// Regression: only those that the validator refused had one.
func TestUserCertificateAudit(t *testing.T) {
	p := pushPKI(t)
	policy := ua.SecurityPolicyURIBasic256Sha256
	ecc := p.ECC.Server[testpki.CurveP256].Cert
	for _, tc := range []struct {
		name   string
		cert   []byte
		status ua.StatusCode
	}{
		{"junk", []byte("no certificate"), ua.StatusBadCertificateInvalid},
		{"a key that does not fit the policy", ecc, ua.StatusBadCertificatePolicyCheckFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, audits := auditTestServer(t, WithX509UserValidator(func([]byte) error { return nil }))
			srv.cfg.certificate, srv.cfg.privateKey = p.ServerCert, p.ServerKey
			srv.endpoints = []*ua.EndpointDescription{{UserIdentityTokens: []*ua.UserTokenPolicy{
				{PolicyID: "x509", TokenType: ua.UserTokenTypeCertificate, SecurityPolicyURI: policy},
			}}}
			sc := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone})
			sess := srv.sb.NewSession()
			sess.channel.Store(sc)
			svc := &SessionService{srv: srv}
			req := &ua.ActivateSessionRequest{
				RequestHeader:      auditHeader(sess),
				UserIdentityToken:  ua.NewExtensionObject(&ua.X509IdentityToken{PolicyID: "x509", CertificateData: tc.cert}),
				UserTokenSignature: &ua.SignatureData{Signature: []byte("signature")},
			}
			ctx, report := srv.withCertReport(context.Background(), req)
			err := svc.validateX509UserToken(ctx, sc, sess, req, req.UserIdentityToken.Value.(*ua.X509IdentityToken))
			require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)
			srv.sessionServiceDone(sc, sess, req, nil, err, report)
			evs := audits(id.AuditCertificateInvalidEventType)
			require.Len(t, evs, 1)
			require.Equal(t, tc.status, fieldOf(evs[0], "StatusCodeId"))
			require.Equal(t, tc.cert, fieldOf(evs[0], "Certificate"))
			act := audits(id.AuditActivateSessionEventType)
			require.Len(t, act, 1)
			require.Equal(t, ua.StatusBadIdentityTokenInvalid, fieldOf(act[0], "StatusCodeId"))
			require.Contains(t, auditMessage(act[0]), hex.EncodeToString(evs[0].EventID()))
		})
	}
}
