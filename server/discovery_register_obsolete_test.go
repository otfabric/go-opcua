// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	opcuaerrors "github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// TestRegistration_ObsoletePolicies: a registration uses an obsolete policy
// of the discovery server only when it is allowed and there is no other, and
// goes without security in its place in no case.
func TestRegistration_ObsoletePolicies(t *testing.T) {
	t.Parallel()
	ldsCert, ldsKey, err := testpki.SelfSigned("lds", "urn:test:register:lds")
	require.NoError(t, err)
	cert, key, err := testpki.SelfSigned("registrant", "urn:test:register:obsolete")
	require.NoError(t, err)
	sae := ua.MessageSecurityModeSignAndEncrypt
	const basic256, rsa15, good = ua.SecurityPolicyURIBasic256, ua.SecurityPolicyURIBasic128Rsa15, ua.SecurityPolicyURIBasic256Sha256

	for name, tc := range map[string]struct {
		lds  []string
		reg  []RegistrationOption
		want string // "" is ErrObsoleteSecurityPolicy
	}{
		"only obsolete":                  {[]string{basic256, rsa15}, nil, ""},
		"only obsolete, insecure":        {[]string{basic256}, []RegistrationOption{RegisterInsecure()}, ""},
		"the other allowed":              {[]string{basic256}, []RegistrationOption{RegisterObsoleteSecurityPolicies("Basic128Rsa15")}, ""},
		"allowed":                        {[]string{basic256}, []RegistrationOption{RegisterObsoleteSecurityPolicies("Basic256")}, basic256},
		"pinned and allowed":             {[]string{basic256, good}, []RegistrationOption{RegisterSecurity(basic256, sae), RegisterObsoleteSecurityPolicies(basic256)}, basic256},
		"another first":                  {[]string{good, basic256}, []RegistrationOption{RegisterObsoleteSecurityPolicies(basic256)}, good},
		"another last":                   {[]string{basic256, good}, []RegistrationOption{RegisterObsoleteSecurityPolicies(basic256)}, good},
		"another, the obsolete one left": {[]string{basic256, good}, nil, good},
	} {
		t.Run(name, func(t *testing.T) {
			opts := []Option{Certificate(ldsCert), PrivateKey(ldsKey), InsecureNoSecurity(), WithClientCertificateTrustList(cert)}
			for _, p := range tc.lds {
				opts = append(opts, EnableSecurity(p, sae))
			}
			_, url := startedLDS(t, []LDSOption{LDSAllowInsecureRegistration()}, opts...)
			_, events := registrant(t, url, "urn:test:register:obsolete", append([]RegistrationOption{RegisterBackoff(time.Hour, time.Hour)}, tc.reg...),
				Certificate(cert), PrivateKey(key), EnableSecurity("Basic256Sha256", sae))
			ev := nextEvent(t, events)
			if tc.want == "" {
				require.ErrorIs(t, ev.Err, opcuaerrors.ErrObsoleteSecurityPolicy)
				return
			}
			require.NoError(t, ev.Err)
			require.Equal(t, tc.want, ev.SecurityPolicyURI)
		})
	}

	_, err = New(InsecureNoSecurity(), WithDiscoveryRegistration("opc.tcp://localhost:4840", RegisterSecurity(basic256, sae)))
	require.ErrorIs(t, err, opcuaerrors.ErrObsoleteSecurityPolicy)
	_, err = New(InsecureNoSecurity(), WithDiscoveryRegistration("opc.tcp://localhost:4840", RegisterObsoleteSecurityPolicies("Basic256Sha256")))
	require.ErrorContains(t, err, "not an obsolete security policy")
}
