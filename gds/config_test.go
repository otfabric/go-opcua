// SPDX-License-Identifier: MIT

package gds_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

func TestConfigurationMethods(t *testing.T) {
	p := pki(t)
	srv, url := newServer(t, server.PushManagement{})
	g := admin(t, url)
	ctx := context.Background()

	types, certs, err := g.GetCertificates(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, []*ua.NodeID{gds.RsaSha256ApplicationCertificateType}, types)
	require.Equal(t, [][]byte{p.ServerCert}, certs)

	self := &gds.SelfSignedCertificate{
		CertificateType: gds.RsaSha256ApplicationCertificateType,
		SubjectName:     "CN=renewed/O=otfabric",
		DNSNames:        []string{"localhost"},
		LifetimeInDays:  10,
	}
	_, err = g.CreateSelfSignedCertificate(ctx, self)
	require.ErrorIs(t, err, ua.StatusBadInvalidState)
	d, err := g.TransactionDiagnostics(ctx)
	require.NoError(t, err)
	require.Equal(t, &gds.TransactionDiagnostics{Result: ua.StatusBadOutOfService}, d, "no transaction has started")
	require.NoError(t, g.DeleteCertificate(ctx, nil, gds.RsaSha256ApplicationCertificateType))
	cert, err := g.CreateSelfSignedCertificate(ctx, self)
	require.NoError(t, err)
	parsed, err := uapolicy.ParseCertificate(cert)
	require.NoError(t, err)
	require.Equal(t, "renewed", parsed.Subject.CommonName)
	d, err = g.TransactionDiagnostics(ctx)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadInvalidState, d.Result)
	require.Equal(t, []*ua.NodeID{gds.DefaultApplicationGroup}, d.AffectedCertificateGroups)
	require.Empty(t, d.AffectedTrustLists)
	require.True(t, d.EndTime.IsZero() || d.EndTime.Before(d.StartTime), "in progress")
	require.NoError(t, g.ApplyChanges(ctx))
	_, certs, err = g.GetCertificates(ctx, gds.DefaultApplicationGroup)
	require.NoError(t, err)
	require.Equal(t, [][]byte{cert}, certs)
	d, err = g.TransactionDiagnostics(ctx)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, d.Result)

	// The HTTPS trust list over its own TrustList object.
	h := g.WithTrustList(gds.HTTPSTrustList)
	require.ErrorIs(t, h.AddCertificate(ctx, p.CACert, true), ua.StatusBadCertificateInvalid, "Part 12 §7.8.2.6: no CA certificates")
	trustCA(t, h, p.CACert)
	require.ErrorIs(t, h.RemoveCertificate(ctx, gds.Thumbprint(p.CACert), true), ua.StatusBadTransactionPending, "Part 12 §7.8.2.7")
	require.NoError(t, g.ApplyChanges(ctx))
	require.NoError(t, h.RemoveCertificate(ctx, gds.Thumbprint(p.CACert), true))
	require.ErrorIs(t, h.AddCertificate(ctx, p.UserCert, true), ua.StatusBadTransactionPending, "Part 12 §7.8.2.6")
	require.NoError(t, g.ApplyChanges(ctx))
	require.ErrorIs(t, h.AddCertificate(ctx, p.CACert, false), ua.StatusBadCertificateInvalid, "Part 12 §7.8.2.6: no issuer certificates")
	required, err := h.WriteTrustList(ctx, &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksTrustedCertificates | ua.TrustListMasksIssuerCertificates),
		TrustedCertificates: [][]byte{p.UserCert},
		IssuerCertificates:  [][]byte{p.CACert},
	})
	require.NoError(t, err)
	require.True(t, required)
	d, err = g.TransactionDiagnostics(ctx)
	require.NoError(t, err)
	require.Equal(t, []*ua.NodeID{gds.HTTPSTrustList}, d.AffectedTrustLists)
	require.NoError(t, g.ApplyChanges(ctx))
	tl, err := h.ReadTrustList(ctx, ua.TrustListMasksAll)
	require.NoError(t, err)
	require.Equal(t, [][]byte{p.UserCert}, tl.TrustedCertificates)
	require.Equal(t, [][]byte{p.CACert}, tl.IssuerCertificates)
	require.Equal(t, tl.TrustedCertificates, srv.GroupTrustList(gds.DefaultHTTPSGroup).TrustedCertificates)

	require.NoError(t, g.ResetToServerDefaults(ctx))
	require.Equal(t, ua.ServerStateShutdown, srv.Status().State, "Part 12 §7.10.13")
	_, certs, err = g.GetCertificates(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, [][]byte{p.ServerCert}, certs)
	require.Empty(t, srv.GroupTrustList(gds.DefaultHTTPSGroup).TrustedCertificates)

	// Not for others.
	op, err := dial(t, url, ua.MessageSecurityModeSignAndEncrypt, identity{p.ClientCert, p.ClientKey}, opUser, opPass)
	require.NoError(t, err)
	_, err = gds.New(op).TransactionDiagnostics(ctx)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = gds.New(op).CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{})
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	require.ErrorIs(t, gds.New(op).ResetToServerDefaults(ctx), ua.StatusBadUserAccessDenied)
}

// TestMisbehavingConfigurationServer: a push server whose methods answer
// what a misbehaving server could.
func TestMisbehavingConfigurationServer(t *testing.T) {
	p := pki(t)
	var plain atomic.Bool
	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID {
			if plain.Load() {
				return nil
			}
			return []*ua.NodeID{ua.RoleSecurityAdmin.NodeID()}
		}),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithPushManagement(server.PushManagement{TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}}}),
	)
	require.NoError(t, err)
	reg := func(m uint32, h handler) {
		srv.RegisterMethod(ua.NewNumericNodeID(0, id.ServerConfiguration), ua.NewNumericNodeID(0, m),
			func(_ context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				return h(args)
			})
	}
	reg(id.ServerConfigurationGetCertificates, out([]*ua.NodeID{gds.HTTPSCertificateType}, [][]byte{}))
	reg(id.ServerConfigurationCreateSelfSignedCertificate, out([]byte{}))
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	c, err := dial(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), ua.MessageSecurityModeSignAndEncrypt, identity{p.ClientCert, p.ClientKey}, "", "")
	require.NoError(t, err)
	g := gds.New(c)
	ctx := context.Background()
	_, _, err = g.GetCertificates(ctx, nil)
	require.ErrorContains(t, err, "same length")
	_, err = g.CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{})
	require.ErrorContains(t, err, "no certificate")
	plain.Store(true)
	pc, err := dial(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), ua.MessageSecurityModeSignAndEncrypt, identity{p.ClientCert, p.ClientKey}, "", "")
	require.NoError(t, err)
	_, err = gds.New(pc).TransactionDiagnostics(ctx)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)

	reg(id.ServerConfigurationGetCertificates, out(nil, nil))
	types, certs, err := g.GetCertificates(ctx, gds.DefaultUserTokenGroup)
	require.NoError(t, err)
	require.Empty(t, types)
	require.Empty(t, certs)
	// The outputs are checked against the declaration (Part 12 §7.10.8).
	reg(id.ServerConfigurationGetCertificates, out("x", [][]byte{}))
	_, _, err = g.GetCertificates(ctx, nil)
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "output argument 0 (CertificateTypeIds)")
	// The outputs are checked against the declaration (Part 12 §7.10.6).
	reg(id.ServerConfigurationCreateSelfSignedCertificate, out("x"))
	_, err = g.CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{})
	require.ErrorIs(t, err, ua.StatusBadTypeMismatch)
	require.ErrorContains(t, err, "output argument 0 (Certificate)")

	require.NoError(t, c.Close(ctx))
	_, err = g.TransactionDiagnostics(ctx)
	require.Error(t, err)
	_, _, err = g.GetCertificates(ctx, nil)
	require.Error(t, err)
	_, err = gds.New(c).CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{})
	require.Error(t, err)
	require.Error(t, gds.New(c).ResetToServerDefaults(ctx))
	require.Error(t, gds.New(c).DeleteCertificate(ctx, nil, nil))
	_, err = gds.New(c).CertificateGroups(ctx)
	require.Error(t, err)
}

// TestDeleteCertificateAndGroups: DeleteCertificate, and a certificate
// group of the application found by browsing.
func TestDeleteCertificateAndGroups(t *testing.T) {
	p := pki(t)
	p256 := p.ECC.Server[testpki.CurveP256]
	tlsClient := ua.NewNumericNodeID(0, id.TLSClientCertificateType)
	srv, url := newServer(t, server.PushManagement{CertificateGroups: []server.CertificateGroup{{
		Name:             "Outgoing",
		CertificateTypes: []*ua.NodeID{tlsClient},
	}}}, server.ApplicationIdentity(p256.Cert, p256.Key))
	g := admin(t, url)
	ctx := context.Background()

	groups, err := g.CertificateGroups(ctx)
	require.NoError(t, err)
	var names []string
	for _, cg := range groups {
		names = append(names, cg.Name)
	}
	require.Equal(t, []string{"DefaultApplicationGroup", "DefaultHttpsGroup", "DefaultUserTokenGroup", "Outgoing"}, names)
	require.True(t, groups[0].TrustList.Equal(gds.DefaultTrustList))
	out := groups[3]
	require.True(t, out.Group.Equal(srv.CertificateGroupID("Outgoing")))

	// Its trust list and certificate.
	trustCA(t, g.WithTrustList(out.TrustList), p.CACert)
	cert, err := g.CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{CertificateGroup: out.Group, SubjectName: "CN=outgoing", IPAddresses: []string{"127.0.0.1"}, LifetimeInDays: 2})
	require.NoError(t, err)
	require.NoError(t, g.ApplyChanges(ctx))
	require.Equal(t, [][]byte{p.CACert}, srv.GroupTrustList(out.Group).TrustedCertificates)
	types, certs, err := g.GetCertificates(ctx, out.Group)
	require.NoError(t, err)
	require.Equal(t, []*ua.NodeID{tlsClient}, types)
	require.Equal(t, [][]byte{cert}, certs)

	// The P-256 certificate no endpoint uses is deleted.
	require.NoError(t, g.DeleteCertificate(ctx, nil, gds.EccNistP256ApplicationCertificateType))
	require.ErrorIs(t, g.DeleteCertificate(ctx, nil, gds.EccNistP256ApplicationCertificateType), ua.StatusBadInvalidState)
	require.NoError(t, g.ApplyChanges(ctx))
	_, certs, err = g.GetCertificates(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, [][]byte{p.ServerCert}, certs)
	require.NoError(t, g.DeleteCertificate(ctx, out.Group, nil))
	require.NoError(t, g.ApplyChanges(ctx))
	cert, _, _ = srv.GroupCertificate(out.Group, nil)
	require.Nil(t, cert)

	// The one of the endpoints is not.
	require.NoError(t, g.DeleteCertificate(ctx, nil, gds.RsaSha256ApplicationCertificateType))
	require.ErrorIs(t, g.ApplyChanges(ctx), ua.StatusBadInvalidState)
	require.ErrorIs(t, g.CancelChanges(ctx), ua.StatusBadNothingToDo, "the failed ApplyChanges ended the transaction")

	op, err := dial(t, url, ua.MessageSecurityModeSignAndEncrypt, identity{p.ClientCert, p.ClientKey}, opUser, opPass)
	require.NoError(t, err)
	require.ErrorIs(t, gds.New(op).DeleteCertificate(ctx, nil, nil), ua.StatusBadUserAccessDenied)
}
