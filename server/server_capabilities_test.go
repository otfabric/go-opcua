// SPDX-License-Identifier: MIT

package server

import (
	"path/filepath"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// capabilityOf returns the value of a ServerCapabilities Property.
func capabilityOf(t *testing.T, srv *Server, n uint32) any {
	t.Helper()
	dv := srv.Node(ua.NewNumericNodeID(0, n)).Value()
	require.NotNil(t, dv, "node %d has a value", n)
	require.Equal(t, ua.StatusOK, dv.Status)
	return dv.Value.Value()
}

// TestServerCapabilitiesMandatory: every Mandatory Property of
// ServerCapabilitiesType has a value of its DataType (Part 5 §6.3.2).
func TestServerCapabilitiesMandatory(t *testing.T) {
	srv, err := New()
	require.NoError(t, err)
	require.Equal(t, []string{}, capabilityOf(t, srv, id.ServerServerCapabilitiesServerProfileArray))
	require.Equal(t, []string{"en"}, capabilityOf(t, srv, id.ServerServerCapabilitiesLocaleIDArray))
	require.Equal(t, float64(0), capabilityOf(t, srv, id.ServerServerCapabilitiesMinSupportedSampleRate))
	require.Equal(t, uint16(defaultMaxBrowseContinuationPoints), capabilityOf(t, srv, id.ServerServerCapabilitiesMaxBrowseContinuationPoints))
	require.Equal(t, uint16(defaultMaxQueryContinuationPoints), capabilityOf(t, srv, id.ServerServerCapabilitiesMaxQueryContinuationPoints))
	require.Equal(t, uint16(maxHistoryContinuationPoints), capabilityOf(t, srv, id.ServerServerCapabilitiesMaxHistoryContinuationPoints))
	require.Equal(t, []*ua.ExtensionObject{}, capabilityOf(t, srv, id.ServerServerCapabilitiesSoftwareCertificates))
}

func TestServerCapabilitiesOptions(t *testing.T) {
	profiles := []string{"http://opcfoundation.org/UA-Profile/Server/MicroEmbeddedDevice2017"}
	locales := []string{"en", "de"}
	srv, err := New(WithServerProfiles(profiles...), WithLocaleIDs(locales...))
	require.NoError(t, err)
	profiles[0], locales[0] = "changed", "changed"
	require.Equal(t, []string{"http://opcfoundation.org/UA-Profile/Server/MicroEmbeddedDevice2017"}, capabilityOf(t, srv, id.ServerServerCapabilitiesServerProfileArray), "the option keeps a copy")
	require.Equal(t, []string{"en", "de"}, capabilityOf(t, srv, id.ServerServerCapabilitiesLocaleIDArray))

	got := capabilityOf(t, srv, id.ServerServerCapabilitiesServerProfileArray).([]string)
	got[0] = "changed"
	require.Equal(t, "http://opcfoundation.org/UA-Profile/Server/MicroEmbeddedDevice2017", capabilityOf(t, srv, id.ServerServerCapabilitiesServerProfileArray).([]string)[0], "each read is a copy")

	none, err := New(WithServerProfiles(), WithLocaleIDs())
	require.NoError(t, err)
	require.Equal(t, []string{}, capabilityOf(t, none, id.ServerServerCapabilitiesServerProfileArray))
	require.Equal(t, []string{"en"}, capabilityOf(t, none, id.ServerServerCapabilitiesLocaleIDArray), "no LocaleIds is the default")
}

// TestServerProfilesDefault: without WithServerProfiles the
// ServerProfileArray is the list the inventory evidences
// (server_profiles_gen.go, docs/profiles.md) if the configuration, with the
// minimum numbers of its limits, provides the units of its Profiles (Part 5
// §6.3.2, "in its current configuration"), never Null; WithServerProfiles
// with no URIs replaces it with the empty array.
func TestServerProfilesDefault(t *testing.T) {
	t.Parallel()
	micro := []string{"http://opcfoundation.org/UA-Profile/Server/MicroEmbeddedDevice2025"}
	limits := func(change func(*OperationalLimits)) Option {
		l := capabilities.OperationalLimits
		change(&l)
		return WithOperationLimits(l)
	}
	dir := t.TempDir()
	cert := WithDefaultCertificate(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	tcp := EndPoint("localhost", 4840)
	secure := EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	for _, tc := range []struct {
		name string
		opts []Option
		want []string
	}{
		{"Full", []Option{tcp, secure, cert}, micro},
		{"NoEndpoint", []Option{secure, cert}, []string{}},
		{"NoSecurity", []Option{tcp, InsecureNoSecurity(), cert}, []string{}},
		{"NoCertificate", []Option{tcp, secure}, []string{}},
		{"Serial", []Option{tcp, secure, cert, WithParallelSessions(false)}, []string{}},
		{"NoModelChange", []Option{tcp, secure, cert, WithModelChangeEvents(false)}, []string{}},
		// The least limits the units allow, all at once.
		{"LeastLimits", []Option{
			tcp, secure, cert, WithMaxSessions(2), WithMaxSubscriptions(1), WithMaxSubscriptionsPerSession(1),
			WithMaxMonitoredItems(2), WithMaxMonitoredItemsPerSession(2), WithMaxMonitoredItemsPerSubscription(2),
			WithMaxBrowseContinuationPoints(1), limits(func(l *OperationalLimits) { l.MaxNodesPerRead, l.MaxMonitoredItemsPerCall = 2, 1 }),
		}, micro},
		// Each of them one lower.
		{"OneSession", []Option{tcp, secure, cert, WithMaxSessions(1)}, []string{}},
		{"OneItem", []Option{tcp, secure, cert, WithMaxMonitoredItems(1)}, []string{}},
		{"OneItemPerSession", []Option{tcp, secure, cert, WithMaxMonitoredItemsPerSession(1)}, []string{}},
		{"OneItemPerSubscription", []Option{tcp, secure, cert, WithMaxMonitoredItemsPerSubscription(1)}, []string{}},
		{"OneNodePerRead", []Option{tcp, secure, cert, limits(func(l *OperationalLimits) { l.MaxNodesPerRead = 1 })}, []string{}},
		// Zero selects the default, or is no limit (OperationLimits).
		{"ZeroIsDefault", []Option{
			tcp, secure, cert, WithMaxSessions(0), WithMaxSubscriptions(0), WithMaxSubscriptionsPerSession(0),
			WithMaxMonitoredItems(0), WithMaxMonitoredItemsPerSession(0), WithMaxMonitoredItemsPerSubscription(0),
			WithMaxBrowseContinuationPoints(0), WithOperationLimits(OperationalLimits{}),
		}, micro},
		// A limit of an optional unit is no matter of the Profile.
		{"OneNodePerWrite", []Option{tcp, secure, cert, limits(func(l *OperationalLimits) { l.MaxNodesPerWrite = 1 })}, micro},
		{"Replaced", []Option{tcp, secure, cert, WithMaxSessions(1), WithServerProfiles("urn:own")}, []string{"urn:own"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := New(tc.opts...)
			require.NoError(t, err)
			require.Equal(t, tc.want, capabilityOf(t, srv, id.ServerServerCapabilitiesServerProfileArray))
		})
	}

	cfg := &serverConfig{}
	require.NoError(t, WithServerProfiles()(cfg))
	require.NotNil(t, cfg.serverProfiles, "no URIs is a list, not the default")
	require.Equal(t, []string{}, cfg.serverProfileArray())
}

// unitNames returns the ConformanceUnits Property of srv, all of namespace
// 0.
func unitNames(t *testing.T, srv *Server) []string {
	t.Helper()
	names := []string{}
	for _, u := range capabilityOf(t, srv, id.ServerServerCapabilitiesConformanceUnits).([]*ua.QualifiedName) {
		require.Zero(t, u.NamespaceIndex, u.Name)
		names = append(names, u.Name)
	}
	return names
}

// TestConformanceUnitsDefault: without WithConformanceUnits the
// ConformanceUnits Property (Part 5 §6.3.2) is the evidenced units of a
// server (server_profiles_gen.go) without those the configuration does not
// provide.
func TestConformanceUnitsDefault(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	dir := t.TempDir()
	cert := WithDefaultCertificate(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	tcp := EndPoint("localhost", 4840)
	secure := EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	ecc := func(c, policy string) []Option {
		return []Option{
			ApplicationIdentity(p.ECC.Server[c].Cert, p.ECC.Server[c].Key),
			EnableSecurity(policy, ua.MessageSecurityModeSignAndEncrypt),
		}
	}
	anyUser := []Option{EnableAuthMode(ua.UserTokenTypeUserName), WithUsernameValidator(func(string, string) error { return nil })}
	const (
		tcpUnit    = "Protocol UA TCP"
		uasc       = "UA Secure Conversation"
		certUnit   = "Security Default ApplicationInstance Certificate"
		eccUnit    = "Security ECC Policy"
		noAppAuth  = "Security – No Application Authentication"
		changeUser = "Session Change User"
	)
	// What a server with Anonymous users and an RSA certificate has not.
	optional := []string{eccUnit, noAppAuth, changeUser}
	full := []Option{tcp, secure, cert, EnableAuthMode(ua.UserTokenTypeAnonymous)}
	for _, tc := range []struct {
		name    string
		opts    []Option
		missing []string
	}{
		{"Anonymous", full, optional},
		{"NoEndpoint", []Option{secure, cert}, append([]string{tcpUnit, uasc}, optional...)},
		{"WebSocketOnly", []Option{WebSocketEndPoint("localhost", 4843), secure, cert}, append([]string{tcpUnit}, optional...)},
		{"NoSecurity", []Option{tcp, InsecureNoSecurity(), cert}, append([]string{certUnit}, optional...)},
		{"NoCertificate", []Option{tcp, secure}, append([]string{certUnit}, optional...)},
		{"Serial", append([]Option{WithParallelSessions(false)}, full...), append([]string{"Session Multiple"}, optional...)},
		{"OneSession", append([]Option{WithMaxSessions(1)}, full...), append([]string{"Session Multiple"}, optional...)},
		{"NoModelChange", append([]Option{WithModelChangeEvents(false)}, full...), append([]string{"Base Info SemanticChange Bit"}, optional...)},
		{"OneItem", append([]Option{WithMaxMonitoredItems(1)}, full...), append([]string{"Monitor Items 2"}, optional...)},
		{"OneNode", append([]Option{WithOperationLimits(OperationalLimits{MaxNodesPerRead: 1, MaxNodesPerWrite: 1})}, full...),
			append([]string{"Attribute Read", "Attribute Write Values"}, optional...)},

		// Users: without Anonymous the certificate of the client may be
		// only for the messages.
		// Since v1.50.0 a server without a trust list trusts no client
		// certificate: it authenticates applications with an empty list.
		{"Users", append([]Option{tcp, secure, cert}, anyUser...), []string{eccUnit, noAppAuth}},
		{"UsersUntrusted", append([]Option{tcp, secure, cert, WithInsecureAcceptUntrustedClientCertificates()}, anyUser...), []string{eccUnit}},
		{"UsersTrustList", append([]Option{tcp, secure, cert, WithClientCertificateTrustList(p.CACert)}, anyUser...), []string{eccUnit, noAppAuth}},
		{"UsersAndAnonymous", append(anyUser, full...), []string{eccUnit, noAppAuth}},
		{"UsersWithoutValidator", []Option{tcp, secure, cert, EnableAuthMode(ua.UserTokenTypeUserName)}, optional},
		{"UsersOnNone", append([]Option{tcp, InsecureNoSecurity(), cert}, anyUser...), append([]string{certUnit}, optional...)},
		{"UsersOnNoneAllowed", append([]Option{tcp, InsecureNoSecurity(), cert, AllowUsernameOnNone()}, anyUser...), []string{certUnit, eccUnit, noAppAuth}},
		{"X509Users", []Option{tcp, secure, cert, EnableAuthMode(ua.UserTokenTypeCertificate), WithX509UserValidator(func([]byte) error { return nil })}, []string{eccUnit, noAppAuth}},
		{"X509UsersWithoutValidator", []Option{tcp, secure, cert, EnableAuthMode(ua.UserTokenTypeCertificate)}, optional},
		{"IssuedTokens", []Option{tcp, secure, cert, EnableAuthMode(ua.UserTokenTypeIssuedToken),
			WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil })}, []string{eccUnit, noAppAuth}},
		{"IssuedTokensWithoutValidator", []Option{tcp, secure, cert, EnableAuthMode(ua.UserTokenTypeIssuedToken)}, optional},

		{"Roles", append([]Option{WithAccessController(NewRBACAccessController(nil))}, full...), []string{eccUnit, noAppAuth, changeUser}},
		{"P256", append(ecc(testpki.CurveP256, ua.SecurityPolicyURIECCNistP256), full...), []string{noAppAuth, changeUser}},
		{"P256ChaCha", append(ecc(testpki.CurveP256, ua.SecurityPolicyURIECCNistP256ChaChaPoly), full...), []string{noAppAuth, changeUser}},
		{"Curve25519", append(ecc(testpki.CurveEd25519, ua.SecurityPolicyURIECCCurve25519), full...), []string{noAppAuth, changeUser}},
		// [ECC-A] and [ECC-B] are not the policies of P-384, and a policy
		// needs its certificate.
		{"P384", append(ecc(testpki.CurveP384, ua.SecurityPolicyURIECCNistP384), full...), optional},
		{"P256WithoutCertificate", append([]Option{EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign)}, full...), optional},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := New(tc.opts...)
			require.NoError(t, err)
			got := unitNames(t, srv)
			require.IsIncreasing(t, got)
			require.Subset(t, evidencedServerUnits, got, "only evidenced units")
			require.ElementsMatch(t, evidencedServerUnits, append(got, tc.missing...))
		})
	}
}

// TestUnitConditions: the units with a condition on the configuration are
// evidenced ones, and the mandatory units of the Profiles are units of the
// ConformanceUnits Property.
func TestUnitConditions(t *testing.T) {
	require.IsIncreasing(t, evidencedServerUnits)
	for unit := range unitConditions {
		require.Contains(t, evidencedServerUnits, unit)
	}
	for _, p := range evidencedServerProfiles {
		require.NotEmpty(t, p.units)
		require.Subset(t, evidencedServerUnits, p.units, p.uri)
	}
}

// TestWithConformanceUnits: the option replaces the computed units, also
// with none, and keeps and serves copies; the ServerProfileArray stays.
func TestWithConformanceUnits(t *testing.T) {
	_, err := New(WithConformanceUnits(nil))
	require.ErrorContains(t, err, "nil conformance unit")

	units := []*ua.QualifiedName{{Name: "View Basic 2"}, {NamespaceIndex: 2, Name: "DI Information Model"}}
	want := []*ua.QualifiedName{{Name: "View Basic 2"}, {NamespaceIndex: 2, Name: "DI Information Model"}}
	dir := t.TempDir()
	srv, err := New(
		EndPoint("localhost", 4840),
		EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		WithDefaultCertificate(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")),
		WithConformanceUnits(units...),
	)
	require.NoError(t, err)
	units[0].Name = "changed"
	got := capabilityOf(t, srv, id.ServerServerCapabilitiesConformanceUnits).([]*ua.QualifiedName)
	require.Equal(t, want, got, "the option keeps a copy")
	got[1].Name = "changed"
	require.Equal(t, want, capabilityOf(t, srv, id.ServerServerCapabilitiesConformanceUnits), "each read is a copy")
	require.NotEmpty(t, capabilityOf(t, srv, id.ServerServerCapabilitiesServerProfileArray))

	none, err := New(WithConformanceUnits())
	require.NoError(t, err)
	require.Equal(t, []*ua.QualifiedName{}, capabilityOf(t, none, id.ServerServerCapabilitiesConformanceUnits))
}

// TestBindServerCapabilitiesWithoutNode: a server without one of the
// Properties binds the others.
func TestBindServerCapabilitiesWithoutNode(t *testing.T) {
	s := newTestServer()
	require.Equal(t, ua.StatusGood, s.ns0().DeleteNode(ua.NewNumericNodeID(0, id.ServerServerCapabilitiesServerProfileArray)))
	s.bindServerCapabilities()
	require.Nil(t, s.Node(ua.NewNumericNodeID(0, id.ServerServerCapabilitiesServerProfileArray)))
	require.Equal(t, []string{"en"}, capabilityOf(t, s, id.ServerServerCapabilitiesLocaleIDArray))
}
