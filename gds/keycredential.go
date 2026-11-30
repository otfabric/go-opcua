// SPDX-License-Identifier: MIT

package gds

import (
	"context"
	"crypto"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uapolicy"
)

// The push model of KeyCredentials (Part 12 §8.6).

// KeyCredentialConfiguration is the folder of the KeyCredentials of a server
// (Part 12 §8.6.4, i=18155).
var KeyCredentialConfiguration = ua.NewNumericNodeID(0, id.KeyCredentialConfiguration)

// CreateKeyCredential adds a KeyCredentialConfiguration Object to a server (Part
// 12 §8.6.3) and returns its NodeId. It has no secret before
// [Client.UpdateKeyCredential].
func (g *Client) CreateKeyCredential(ctx context.Context, name, resourceURI, profileURI string, endpointURLs []string) (*ua.NodeID, error) {
	in := uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialInput{
		Name: name, ResourceURI: resourceURI, ProfileURI: profileURI, EndpointURLs: stringsOrEmpty(endpointURLs),
	}
	out, err := g.call(ctx, KeyCredentialConfiguration, "CreateCredential", id.KeyCredentialConfigurationCreateCredential, 0, in.Pack()...)
	if err != nil {
		return nil, err
	}
	var o uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialOutput
	if err := o.Unpack(out); err != nil {
		return nil, fmt.Errorf("gds: %w", err)
	}
	return o.CredentialNodeID, nil
}

// EncryptingKey is a public key for the secret of a KeyCredential: the result of
// GetEncryptingKey (Part 12 §8.6.6).
type EncryptingKey struct {
	// PublicKey is the DER encoded certificate for an RSA SecurityPolicy and an
	// ephemeral key for an ECC one.
	PublicKey []byte
	// SecurityPolicyURI is the SecurityPolicy that encrypts the secret.
	SecurityPolicyURI string
}

// GetEncryptingKey asks the server for the key that encrypts the secret of the
// KeyCredential Object credential, for a SecurityPolicy or "" for one the server
// chooses; that of the result "may be different" (Part 12 §8.6.6).
func (g *Client) GetEncryptingKey(ctx context.Context, credential *ua.NodeID, credentialID, securityPolicyURI string) (*EncryptingKey, error) {
	in := uamethod.KeyCredentialConfigurationTypeGetEncryptingKeyInput{CredentialID: credentialID, RequestedSecurityPolicyURI: securityPolicyURI}
	out, err := g.call(ctx, credential, "GetEncryptingKey", id.KeyCredentialConfigurationTypeGetEncryptingKey, 0, in.Pack()...)
	if err != nil {
		return nil, err
	}
	var o uamethod.KeyCredentialConfigurationTypeGetEncryptingKeyOutput
	if err := o.Unpack(out); err != nil {
		return nil, fmt.Errorf("gds: %w", err)
	}
	return &EncryptingKey{PublicKey: o.PublicKey, SecurityPolicyURI: o.RevisedSecurityPolicyURI}, nil
}

// Encrypt encrypts a secret for UpdateCredential (Part 12 §8.6.7, in the format of
// §8.5.6) and returns it with the CertificateThumbprint: an RsaEncryptedSecret (Part
// 4 §7.40.2.4), or for an ECC SecurityPolicy an EccEncryptedSecret (§7.40.2.5) with
// no thumbprint, signed with signer, the key of the certificate chain certificate
// (DER), which the server has to trust. Both are not used for RSA.
func (k *EncryptingKey) Encrypt(secret, certificate []byte, signer crypto.Signer) (encrypted []byte, thumbprint string, err error) {
	// "The Nonce is created by the sender and its length shall be between 32
	// and 128 bytes inclusive" (Part 4 §7.40.2.3).
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce) // it does not fail (crypto/rand)
	if uapolicy.IsECC(k.SecurityPolicyURI) {
		encrypted, err = uapolicy.EncryptSecret(k.SecurityPolicyURI, signer, certificate, k.PublicKey, nonce, secret, time.Now())
	} else {
		encrypted, err = uapolicy.EncryptRSASecret(k.SecurityPolicyURI, k.PublicKey, nonce, secret, time.Now())
		thumbprint = fmt.Sprintf("%X", uapolicy.Thumbprint(k.PublicKey))
	}
	if err != nil {
		return nil, "", fmt.Errorf("gds: encrypt a secret: %w", err)
	}
	return encrypted, thumbprint, nil
}

// KeyCredentialUpdate is the input of [Client.UpdateKeyCredential].
type KeyCredentialUpdate struct {
	// CredentialID is the identifier, such as a user name.
	CredentialID string
	// Secret is the secret, such as a password.
	Secret []byte
	// Encrypt encrypts the secret with the key of GetEncryptingKey, in
	// addition to the encrypted channel.
	Encrypt bool
	// SecurityPolicyURI is the SecurityPolicy that encrypts the secret, and the
	// only one; "" for the one of the server, but an obsolete one.
	SecurityPolicyURI string
	// Certificate and Key sign a secret that is encrypted with an ECC
	// SecurityPolicy.
	Certificate []byte
	Key         crypto.Signer
}

// UpdateKeyCredential sets the CredentialId and the secret of the KeyCredential
// Object credential (Part 12 §8.6.7). With Encrypt the secret is encrypted or not
// sent.
func (g *Client) UpdateKeyCredential(ctx context.Context, credential *ua.NodeID, u *KeyCredentialUpdate) error {
	in := uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput{CredentialID: u.CredentialID, CredentialSecret: u.Secret}
	if u.Encrypt {
		k, err := g.GetEncryptingKey(ctx, credential, u.CredentialID, u.SecurityPolicyURI)
		if err != nil {
			return err
		}
		if u.SecurityPolicyURI != "" && k.SecurityPolicyURI != u.SecurityPolicyURI {
			return fmt.Errorf("gds: %w: the server has %q for %q", errors.ErrUnsupportedSecurityPolicy, k.SecurityPolicyURI, u.SecurityPolicyURI)
		}
		if u.SecurityPolicyURI == "" && ua.IsObsoleteSecurityPolicy(k.SecurityPolicyURI) {
			return fmt.Errorf("gds: %w: %s", errors.ErrObsoleteSecurityPolicy, k.SecurityPolicyURI)
		}
		if in.CredentialSecret, in.CertificateThumbprint, err = k.Encrypt(u.Secret, u.Certificate, u.Key); err != nil {
			return err
		}
		in.SecurityPolicyURI = k.SecurityPolicyURI
	}
	_, err := g.call(ctx, credential, "UpdateCredential", id.KeyCredentialConfigurationTypeUpdateCredential, 0, in.Pack()...)
	return err
}

// DeleteKeyCredential deletes the KeyCredential Object credential (Part 12
// §8.6.8).
func (g *Client) DeleteKeyCredential(ctx context.Context, credential *ua.NodeID) error {
	_, err := g.call(ctx, credential, "DeleteCredential", id.KeyCredentialConfigurationTypeDeleteCredential, 0)
	return err
}
