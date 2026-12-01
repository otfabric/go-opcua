// SPDX-License-Identifier: MIT

package gds

import (
	"fmt"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// ErrNotEncrypted is the error of the Methods that "shall be called from an
// encrypted SecureChannel" (OPC 10000-12), on a channel that is not: the Method
// was not called. It wraps ua.StatusBadSecurityModeInsufficient, the status a
// server has for such a call.
//
// They are StartSigningRequest (§7.9.3), StartNewKeyPairRequest (§7.9.4) and
// FinishRequest (§7.9.5) of a PullClient, and Enroll, which calls them;
// UpdateCertificate (§7.10.5), CreateSigningRequest (§7.10.10) and those of the
// KeyCredentials (§8.6.3, §8.6.6 to §8.6.8) of a Client. An encrypted channel is
// one with the mode SignAndEncrypt, or one of opc.https, which TLS encrypts, with
// a SecurityPolicy other than None. A key or secret that is encrypted itself, such
// as a PEM or PFX with a password, is no substitute.
var ErrNotEncrypted = fmt.Errorf("gds: the SecureChannel is not encrypted, connect to a SignAndEncrypt endpoint, or over opc.https with a security policy: %w",
	ua.StatusBadSecurityModeInsufficient)

// encryptedMethods are the Methods whose clause asks for an encrypted
// SecureChannel.
var encryptedMethods = map[string]bool{
	"StartSigningRequest":    true, // §7.9.3
	"StartNewKeyPairRequest": true, // §7.9.4
	"FinishRequest":          true, // §7.9.5
	"UpdateCertificate":      true, // §7.10.5
	"CreateSigningRequest":   true, // §7.10.10
	"CreateCredential":       true, // §8.6.3
	"GetEncryptingKey":       true, // §8.6.6
	"UpdateCredential":       true, // §8.6.7
	"DeleteCredential":       true, // §8.6.8
}

// mayCall returns ErrNotEncrypted if the Method name needs an encrypted channel
// and that of c is not one. It is asked before anything is sent for the call.
func mayCall(c *opcua.Client, name string) error {
	if !encryptedMethods[name] {
		return nil
	}
	sc := c.SecureChannel()
	if sc == nil {
		return fmt.Errorf("gds: %s: %w", name, ua.StatusBadServerNotConnected)
	}
	sec := channelsec.Message(sc.SecurityMode())
	if sc.IsHTTPS() || sc.IsWebSocketJSON() {
		// There is no secure conversation: the mode encrypts nothing. Whether
		// the server has SignAndEncrypt enabled for the policy is its own check.
		sec = channelsec.Security{
			Mode:                     min(sc.SecurityMode(), ua.MessageSecurityModeSign),
			TransportConfidentiality: true, TransportIntegrity: true,
			ApplicationAuthenticationRequired: sc.SecurityPolicyURI() != ua.SecurityPolicyURINone,
			EncryptionEnabled:                 true,
		}
	}
	if !sec.Encrypted() {
		return fmt.Errorf("%s was not called: %w", name, ErrNotEncrypted)
	}
	return nil
}
