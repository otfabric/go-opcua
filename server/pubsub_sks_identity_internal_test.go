// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/skscases"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// TestSetSecurityKeysOfAnotherSKS: the keys of one SKS never overwrite those of
// another (OPC 10000-14 §6.2.5.4, §9.1.3.3): SetSecurityKeys is refused for a
// SecurityGroupId that the configuration has under two, whoever calls, and the first
// push after the configuration names another replaces all keys.
func TestSetSecurityKeysOfAnotherSKS(t *testing.T) {
	t.Parallel()
	cert := map[string][]byte{}
	for _, uri := range []string{"urn:sks:x", "urn:sks:y"} {
		der, _, err := testpki.SelfSigned("sks", uri)
		require.NoError(t, err)
		cert[uri] = der
	}
	policy := pubsubsec.Aes128CTR()
	ring := pubsubsec.NewKeyRing("g", policy)
	rings := &pubsubsec.KeyRings{}
	rings.Add(ring)
	var cfg *ua.PubSubConfigurationDataType
	o := &sksOptions{config: func() *ua.PubSubConfigurationDataType { return cfg }, pushed: &keyPushes{}}
	configure := func(services ...[]*ua.EndpointDescription) {
		c := &ua.PubSubConnectionDataType{}
		for _, s := range services {
			c.WriterGroups = append(c.WriterGroups, &ua.WriterGroupDataType{SecurityMode: ua.MessageSecurityModeSign, SecurityGroupID: "g", SecurityKeyServices: s})
		}
		cfg = &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{c}}
	}
	key := func(b byte) []byte {
		k := make([]byte, policy.KeyLength())
		k[0] = b
		return k
	}
	push := func(uri string, token uint32, current byte, future ...byte) ua.StatusCode {
		ctx := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: ua.NewNumericNodeID(1, 1),
			SecurityMode: ua.MessageSecurityModeSignAndEncrypt, ClientCertificate: cert[uri], Identity: &ua.UserNameIdentityToken{UserName: "sks"}})
		keys := [][]byte{}
		for _, b := range future {
			keys = append(keys, key(b))
		}
		_, sc := setSecurityKeys(ctx, rings, o, []*ua.Variant{ua.MustVariant("g"), ua.MustVariant(policy.URI()), ua.MustVariant(token),
			ua.MustVariant(key(current)), ua.MustVariant(keys), ua.MustVariant(0.0), ua.MustVariant(3_600_000.0)})
		return sc
	}
	x, y := skscases.Push("urn:sks:x"), skscases.Push("urn:sks:y")
	list := func(eps ...*ua.EndpointDescription) []*ua.EndpointDescription { return eps }

	configure(list(x), nil, list(x))
	require.Equal(t, ua.StatusOK, push("urn:sks:x", 1, 1, 2, 3))
	require.Equal(t, ua.StatusBadUserAccessDenied, push("urn:sks:y", 1, 9))
	require.Equal(t, []uint32{1, 2, 3}, ring.TokenIDs())

	// Two SKSs for one SecurityGroupId, which no runtime has: neither.
	configure(list(x), list(y))
	require.Equal(t, ua.StatusBadUserAccessDenied, push("urn:sks:x", 1, 9))
	require.Equal(t, ua.StatusBadUserAccessDenied, push("urn:sks:y", 1, 9))
	require.Equal(t, []uint32{1, 2, 3}, ring.TokenIDs())

	// Instances of one redundant SKS continue the list of one another.
	configure(list(x, y), list(y, x))
	require.Equal(t, ua.StatusOK, push("urn:sks:y", 2, 2, 3, 4))
	require.Equal(t, []uint32{1, 2, 3, 4}, ring.TokenIDs())
	require.Equal(t, ua.StatusOK, push("urn:sks:x", 3, 3, 4))
	require.Equal(t, []uint32{1, 2, 3, 4}, ring.TokenIDs())

	// Another SKS: the token id 3 of x is not that of y. What is refused changes nothing.
	configure(list(y))
	require.Equal(t, ua.StatusBadInvalidArgument, push("urn:sks:y", 0, 8))
	require.Equal(t, ua.StatusOK, push("urn:sks:y", 3, 8, 9))
	require.Equal(t, []uint32{3, 4}, ring.TokenIDs())
	k, err := ring.CurrentKeys()
	require.NoError(t, err)
	require.Equal(t, byte(8), k.SigningKey[0])
	require.Equal(t, ua.StatusOK, push("urn:sks:y", 4, 9))
	require.Equal(t, []uint32{3, 4}, ring.TokenIDs())

	// Keys of a policy the ring does not have leave it as it is, and the SKS too.
	configure(list(x))
	require.Equal(t, ua.StatusBadSecurityPolicyRejected, func() ua.StatusCode {
		ctx := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: ua.NewNumericNodeID(1, 1),
			SecurityMode: ua.MessageSecurityModeSignAndEncrypt, ClientCertificate: cert["urn:sks:x"], Identity: &ua.UserNameIdentityToken{UserName: "sks"}})
		_, sc := setSecurityKeys(ctx, rings, o, []*ua.Variant{ua.MustVariant("g"), ua.MustVariant("urn:policy"), ua.MustVariant(uint32(4)),
			ua.MustVariant(key(1)), ua.MustVariant([][]byte{}), ua.MustVariant(0.0), ua.MustVariant(0.0)})
		return sc
	}())
	require.Equal(t, []uint32{3, 4}, ring.TokenIDs())
	require.Equal(t, ua.StatusOK, push("urn:sks:x", 4, 1))
	require.Equal(t, []uint32{4}, ring.TokenIDs())
}
