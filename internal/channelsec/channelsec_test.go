// SPDX-License-Identifier: MIT

package channelsec

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

const (
	none    = ua.MessageSecurityModeNone
	sign    = ua.MessageSecurityModeSign
	encrypt = ua.MessageSecurityModeSignAndEncrypt
)

func TestEncrypted(t *testing.T) {
	t.Parallel()
	https := Security{Mode: sign, TransportConfidentiality: true, TransportIntegrity: true, ApplicationAuthenticationRequired: true, EncryptionEnabled: true}
	with := func(change func(*Security)) Security {
		s := https
		change(&s)
		return s
	}
	for name, tc := range map[string]struct {
		s    Security
		want bool
	}{
		"zero":                     {Security{}, false},
		"None":                     {Message(none), false},
		"Sign":                     {Message(sign), false},
		"SignAndEncrypt":           {Message(encrypt), true},
		"https":                    {https, true},
		"no TLS":                   {with(func(s *Security) { s.TransportConfidentiality = false }), false},
		"integrity only":           {Security{Mode: sign, TransportIntegrity: true, ApplicationAuthenticationRequired: true, EncryptionEnabled: true}, false},
		"no application":           {with(func(s *Security) { s.Mode, s.ApplicationAuthenticationRequired = none, false }), false},
		"SignAndEncrypt disabled":  {with(func(s *Security) { s.EncryptionEnabled = false }), false},
		"integrity does not count": {with(func(s *Security) { s.TransportIntegrity = false }), true},
	} {
		require.Equal(t, tc.want, tc.s.Encrypted(), name)
	}
}

func TestFromContext(t *testing.T) {
	t.Parallel()
	https := Security{Mode: sign, TransportConfidentiality: true, TransportIntegrity: true, ApplicationAuthenticationRequired: true, EncryptionEnabled: true}
	ctx := NewContext(context.Background(), https)
	require.Equal(t, https, FromContext(ctx, sign))
	require.True(t, Encrypted(ctx, sign))
	// Another caller than that of the call in ctx.
	require.Equal(t, Message(none), FromContext(ctx, none))
	require.False(t, Encrypted(ctx, none))
	require.False(t, Encrypted(context.Background(), sign))
	require.True(t, Encrypted(context.Background(), encrypt))
}
