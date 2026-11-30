// SPDX-License-Identifier: MIT

// Package channelsec describes what protects the messages of a channel of the
// server: the MessageSecurityMode of OPC UA and, apart from it, TLS that the
// server terminates itself.
package channelsec

import (
	"context"

	"github.com/otfabric/go-opcua/ua"
)

// Security is the security of a channel. The zero value protects nothing.
type Security struct {
	// Mode is the MessageSecurityMode. TLS does not change it: opc.https has
	// "Sign unless the SecurityPolicy is None" (OPC 10000-6 §7.4.1).
	Mode ua.MessageSecurityMode
	// TransportConfidentiality and TransportIntegrity: the transport
	// encrypts all bytes and protects them against changes (OPC 10000-2
	// §4.5.2.4). Only the listener that terminates TLS in this process
	// sets them.
	TransportConfidentiality, TransportIntegrity bool
	// ApplicationAuthenticationRequired: no session is activated on the channel
	// before the client application proved the key of its certificate, when
	// the SecureChannel is opened or, over opc.https, in the CreateSession /
	// ActivateSession handshake (OPC 10000-6 §7.4.1). It is what the channel
	// requires and no proof that it happened: that is the activated session.
	ApplicationAuthenticationRequired bool
	// EncryptionEnabled: SignAndEncrypt is enabled for the SecurityPolicy.
	EncryptionEnabled bool
}

// Message returns the Security of a channel that the MessageSecurityMode alone
// protects.
func Message(mode ua.MessageSecurityMode) Security {
	return Security{
		Mode:                              mode,
		ApplicationAuthenticationRequired: mode == ua.MessageSecurityModeSign || mode == ua.MessageSecurityModeSignAndEncrypt,
		EncryptionEnabled:                 mode == ua.MessageSecurityModeSignAndEncrypt,
	}
}

// Encrypted reports whether the channel is an encrypted one, for the operations
// that need "an encrypted channel", whatever encrypts it: the
// MessageSecurityMode SignAndEncrypt, or TLS of a channel that requires the
// authentication of the client application and whose SecurityPolicy has
// SignAndEncrypt enabled. It is not a check of the MessageSecurityMode, nor of
// signatures, and it authenticates no one: it is for a request of an activated
// session of the channel.
func (s Security) Encrypted() bool {
	return s.Mode == ua.MessageSecurityModeSignAndEncrypt ||
		s.TransportConfidentiality && s.ApplicationAuthenticationRequired && s.EncryptionEnabled
}

type contextKey struct{}

// NewContext returns ctx with the Security of the channel of a Method call.
func NewContext(ctx context.Context, s Security) context.Context {
	return context.WithValue(ctx, contextKey{}, s)
}

// FromContext returns the Security of the channel of the Method call in ctx,
// whose caller has the MessageSecurityMode mode: that of mode alone if ctx has
// none, or one of another mode.
func FromContext(ctx context.Context, mode ua.MessageSecurityMode) Security {
	if s, ok := ctx.Value(contextKey{}).(Security); ok && s.Mode == mode {
		return s
	}
	return Message(mode)
}

// Encrypted reports whether the channel of the Method call in ctx, whose caller
// has the MessageSecurityMode mode, is encrypted.
func Encrypted(ctx context.Context, mode ua.MessageSecurityMode) bool {
	return FromContext(ctx, mode).Encrypted()
}
