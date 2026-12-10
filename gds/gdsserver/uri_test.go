// SPDX-License-Identifier: MIT

package gdsserver

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

func TestNormalURI(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"urn:a", "urn:Host:App", "urn:host:My App", "http://host/a%20b", "urn:a:%zz", "://"} {
		require.True(t, isNormal(s), s)
	}
	for s, want := range map[string]string{
		"URN:a":           "urn:a",
		"HTTP://host/a":   "http://host/a",
		"http://host/a b": "http://host/a%20b",
		"http://host/é":   "http://host/%C3%A9",
		"urn:a#":          "urn:a",
	} {
		require.False(t, isNormal(s), s)
		require.Equal(t, want, normalURI(s))
		require.True(t, isNormal(want), want)
	}
	_, err := (&ca{}).issue(&leaf{uri: "URN:a"})
	require.ErrorContains(t, err, "normal form")
}

// TestApplicationURI: an ApplicationUri has one form in the directory, that of
// the certificates.
func TestApplicationURI(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{AutoApprove: true})
	ctx := ctxT(t)
	admin := e.admin()
	_, err := admin.RegisterApplication(ctx, record("URN:app:a"))
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	a, err := admin.RegisterApplication(ctx, record("urn:app:a"))
	require.NoError(t, err)
	_, err = admin.RegisterApplication(ctx, record("urn:app:a"))
	require.ErrorIs(t, err, ua.StatusBadEntryExists)
	b, err := admin.RegisterApplication(ctx, record("urn:app:b"))
	require.NoError(t, err)

	for _, uri := range []string{"urn:app:a", "URN:app:a"} {
		recs, err := admin.FindApplications(ctx, uri)
		require.NoError(t, err)
		require.Len(t, recs, 1)
		require.Equal(t, "urn:app:a", recs[0].ApplicationURI)
	}
	for uri, want := range map[string]error{"URN:app:a": ua.StatusBadInvalidArgument, "urn:app:a": ua.StatusBadEntryExists} {
		rec := record(uri)
		rec.ApplicationID = b
		require.ErrorIs(t, admin.UpdateApplication(ctx, rec), want)
	}
	rec := record("urn:app:c")
	rec.ApplicationID = b
	require.NoError(t, admin.UpdateApplication(ctx, rec))
	recs, err := admin.FindApplications(ctx, "urn:app:b")
	require.NoError(t, err)
	require.Empty(t, recs)

	ca := e.caAdmin()
	reqID, err := ca.StartNewKeyPairRequest(ctx, a, nil)
	require.NoError(t, err)
	e.approve(reqID)
	res, err := ca.FinishRequest(ctx, a, reqID)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(res.Certificate)
	require.NoError(t, err)
	require.Equal(t, []string{"urn:app:a"}, certURIs(cert))
}

// TestApplicationURI_Stored: a record of an earlier version whose ApplicationUri
// has another form is kept, and gets no certificate.
func TestApplicationURI_Stored(t *testing.T) {
	t.Parallel()
	const oldID, normalID, reqID = "00000000-0000-0000-0000-00000000000a", "00000000-0000-0000-0000-00000000000b", "00000000-0000-0000-0000-00000000000c"
	store := NewMemoryStore()
	const otherID = "00000000-0000-0000-0000-00000000000d"
	ctx := ctxT(t)
	for _, a := range []*Application{
		{ID: normalID, RecordID: 4, EndpointIDs: []uint32{5}, Record: clientRecord()},
		{ID: otherID, RecordID: 1, EndpointIDs: []uint32{}, Record: record("uRN" + testClientURI[3:])},
		{ID: oldID, RecordID: 2, EndpointIDs: []uint32{3}, Record: record("URN" + testClientURI[3:])},
	} {
		require.NoError(t, store.PutApplication(ctx, a))
	}
	require.Equal(t, testClientURI, normalURI("URN"+testClientURI[3:]))
	require.NoError(t, store.PutMeta(ctx, &Meta{NextRecordID: 6, CounterResetTime: time.Now()}))
	require.NoError(t, store.PutRequest(ctx, &Request{
		ID: reqID, ApplicationID: oldID, CertificateType: id.EccNistP256ApplicationCertificateType, State: RequestApproved,
		Created: time.Now(), PrivateKeyFormat: gds.PrivateKeyFormatPEM,
		ClientCertificateHash: hashOf(pkiOf(t).ECC.Client[testpki.CurveP256].Cert),
	}))
	e := newEnv(t, Config{Store: store, AutoApprove: true, SelfAdmin: selfAdminAll})
	admin, ca, self := e.admin(), e.caAdmin(), e.anonymous()
	old, normal, req := e.gds.guidNode(oldID), e.gds.guidNode(normalID), ua.NewGUIDNodeID(e.gds.Namespace(), reqID)

	// It is found, read and updated.
	for _, uri := range []string{testClientURI, "URN" + testClientURI[3:]} {
		recs, err := admin.FindApplications(ctx, uri)
		require.NoError(t, err)
		require.Len(t, recs, 3)
		require.True(t, recs[0].ApplicationID.Equal(normal), "a client that enrolls takes the first")
		require.True(t, recs[2].ApplicationID.Equal(old))
	}
	rec, err := admin.GetApplication(ctx, old)
	require.NoError(t, err)
	rec.ApplicationNames = []*ua.LocalizedText{ua.NewLocalizedText("renamed")}
	require.NoError(t, admin.UpdateApplication(ctx, rec))
	rec.ApplicationURI = testClientURI
	require.ErrorIs(t, admin.UpdateApplication(ctx, rec), ua.StatusBadEntryExists)
	rec.ApplicationURI = "Urn" + testClientURI[3:]
	require.ErrorIs(t, admin.UpdateApplication(ctx, rec), ua.StatusBadInvalidArgument)
	_, err = admin.RegisterApplication(ctx, record(testClientURI))
	require.ErrorIs(t, err, ua.StatusBadEntryExists)

	// It gets no certificate, for an administrator neither.
	e.approve(req)
	_, err = ca.FinishRequest(ctx, old, req)
	require.ErrorIs(t, err, ua.StatusBadRequestNotAllowed)
	_, err = ca.StartNewKeyPairRequest(ctx, old, nil)
	require.ErrorIs(t, err, ua.StatusBadRequestNotAllowed)
	_, err = ca.StartSigningRequest(ctx, old, nil, nil, csrFor(t, newKey(t, testpki.CurveP256), testClientURI))
	require.ErrorIs(t, err, ua.StatusBadRequestNotAllowed)
	// The client with the normal form is the other application.
	_, err = self.StartNewKeyPairRequest(ctx, old, nil)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = self.StartNewKeyPairRequest(ctx, normal, nil)
	require.NoError(t, err)

	// It is unregistered, with its request; the other one stays.
	require.NoError(t, admin.UnregisterApplication(ctx, old))
	require.Len(t, e.gds.Requests(), 1)
	recs, err := admin.FindApplications(ctx, "URN"+testClientURI[3:])
	require.NoError(t, err)
	require.Len(t, recs, 2)
	require.NoError(t, admin.UnregisterApplication(ctx, e.gds.guidNode(otherID)))
	_, err = admin.GetApplication(ctx, old)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
	require.NoError(t, admin.UnregisterApplication(ctx, normal))
	_, err = admin.RegisterApplication(ctx, record(testClientURI))
	require.NoError(t, err)
}
