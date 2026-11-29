// SPDX-License-Identifier: MIT

package uapolicy

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// RsaEncryptedSecret (Part 4 §7.40.2.3 "EncryptedSecret format", §7.40.2.4
// "RsaEncryptedSecret DataType").
//
// With an RSA security policy the sender creates the symmetric keys and
// encrypts them with the public key of the receiver:
//
//	TypeId            NodeId      i=17545 (RsaEncryptedSecret)
//	EncodingMask      Byte        1
//	Length            UInt32      number of bytes that follow
//	SecurityPolicyUri String
//	Certificate       ByteString  SHA-1 hash of the certificate of the receiver
//	SigningTime       DateTime
//	KeyDataLength     UInt16      length of the encrypted KeyData
//	-- encrypted with the public key of the receiver ------------------
//	SigningKey           ByteString
//	EncryptingKey        ByteString
//	InitializationVector ByteString
//	-- encrypted with EncryptingKey and InitializationVector ----------
//	Nonce             ByteString  the receiver's last session nonce
//	Secret            ByteString
//	Padding           Byte[*]     every byte is the low byte of PaddingSize
//	PaddingSize       UInt16
//	-- end of encrypted data ------------------------------------------
//	Signature         Byte[*]     SymmetricSignatureAlgorithm with SigningKey
//	                              over everything above
//
// "It does not provide any information about who created the
// EncryptedSecret" (§7.40.2.4): the nonce binds it to the session.

// rsaSecretKeys are the key lengths, in bytes, and the hash of the
// SymmetricSignatureAlgorithm (an HMAC) of the RSA policies. All of them
// encrypt with AES-CBC.
var rsaSecretKeys = map[string]struct {
	signing, encrypting int
	hash                crypto.Hash
}{
	ua.SecurityPolicyURIBasic128Rsa15:       {16, 16, crypto.SHA1},
	ua.SecurityPolicyURIBasic256:            {24, 32, crypto.SHA1},
	ua.SecurityPolicyURIBasic256Sha256:      {32, 32, crypto.SHA256},
	ua.SecurityPolicyURIAes128Sha256RsaOaep: {32, 16, crypto.SHA256},
	ua.SecurityPolicyURIAes256Sha256RsaPss:  {32, 32, crypto.SHA256},
}

// rsaSecretPrefixLength is the length of the TypeId (a four byte NodeId), the
// EncodingMask and the Length of an RsaEncryptedSecret.
const rsaSecretPrefixLength = 4 + 1 + 4

// IsRSASecret reports whether data, the password or the token data of a user
// identity token, is in the RsaEncryptedSecret format: "The EncryptedSecret
// format starts with a TypeId, EncodingMask and Length" (Part 4 §7.40.2.1).
func IsRSASecret(data []byte) bool {
	buf := ua.NewBuffer(data)
	typeID := new(ua.NodeID)
	buf.ReadStruct(typeID)
	mask := buf.ReadUint8()
	length := buf.ReadUint32()
	return buf.Error() == nil && typeID.Namespace() == 0 && typeID.Type() != ua.NodeIDTypeString &&
		typeID.IntID() == id.RsaEncryptedSecret && mask == 1 && uint64(buf.Pos())+uint64(length) == uint64(len(data))
}

// EncryptRSASecret creates an RsaEncryptedSecret (Part 4 §7.40.2.4) for the
// RSA security policy uri. receiverCertificate is the application instance
// certificate of the receiver, nonce its last session nonce and secret the
// value to protect.
func EncryptRSASecret(uri string, receiverCertificate, nonce, secret []byte, signingTime time.Time) ([]byte, error) {
	lengths, ok := rsaSecretKeys[uri]
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an RSA policy", errors.ErrUnsupportedSecurityPolicy, uri)
	}
	pub, err := CertificatePublicKey(receiverCertificate)
	if err != nil {
		return nil, err
	}
	asym, err := AsymmetricKeys(uri, nil, pub)
	if err != nil {
		return nil, err
	}

	keys := make([]byte, lengths.signing+lengths.encrypting+AESBlockSize)
	defer clear(keys)
	_, _ = rand.Read(keys) // it does not fail (crypto/rand)
	signingKey, rest := keys[:lengths.signing], keys[lengths.signing:]
	encryptingKey, iv := rest[:lengths.encrypting], rest[lengths.encrypting:]

	kd := ua.NewBuffer(nil)
	kd.WriteByteString(signingKey)
	kd.WriteByteString(encryptingKey)
	kd.WriteByteString(iv)
	defer func() { clear(kd.Bytes()) }()
	keyData, keyErr := asym.Encrypt(kd.Bytes())

	payload := ua.NewBuffer(nil)
	writeSecretPayload(payload, nonce, secret)
	defer func() { clear(payload.Bytes()) }()
	encrypted, payloadErr := (&AES{KeyLength: len(encryptingKey) * 8, IV: iv, Secret: encryptingKey}).Encrypt(payload.Bytes())

	buf := ua.NewBuffer(nil)
	buf.WriteStruct(ua.NewFourByteNodeID(0, id.RsaEncryptedSecret))
	buf.WriteUint8(1)
	lengthPos := buf.Len()
	buf.WriteUint32(0) // patched below
	buf.WriteString(uri)
	buf.WriteByteString(Thumbprint(receiverCertificate))
	buf.WriteTime(signingTime)
	buf.WriteUint16(uint16(len(keyData))) // at most two blocks of 512 bytes
	buf.Write(keyData)
	buf.Write(encrypted)
	if err := stderrors.Join(keyErr, payloadErr, kd.Error(), payload.Error(), buf.Error()); err != nil {
		return nil, err
	}

	// Length counts the bytes after the Length field, signature included
	// (Part 4 §7.40.2.3).
	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[lengthPos:], uint32(len(out)-rsaSecretPrefixLength+lengths.hash.Size()))
	return append(out, (&HMAC{Hash: lengths.hash, Secret: signingKey}).sum(out)...), nil
}

// DecryptRSASecret verifies and decrypts an RsaEncryptedSecret for the RSA
// security policy uri that was made for receiverCertificate, whose private
// key is key. Secret.Certificate of the result is empty: an
// RsaEncryptedSecret does not say who created it.
//
// The caller must still compare Secret.Nonce with the nonce it issued.
func DecryptRSASecret(uri string, key crypto.PrivateKey, receiverCertificate, data []byte) (*Secret, error) {
	lengths, ok := rsaSecretKeys[uri]
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an RSA policy", errors.ErrUnsupportedSecurityPolicy, uri)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok || rsaKey == nil {
		return nil, fmt.Errorf("%w: %s needs an RSA private key to decrypt the secret", errors.ErrInvalidSecurityConfig, uri)
	}
	asym, err := AsymmetricKeys(uri, rsaKey, &rsaKey.PublicKey)
	if err != nil {
		return nil, err
	}
	invalid := func(what string) error {
		return fmt.Errorf("%w: encrypted secret: %s", errors.ErrInvalidCiphertext, what)
	}
	if !IsRSASecret(data) {
		return nil, invalid("not an RsaEncryptedSecret")
	}

	buf := ua.NewBuffer(data)
	buf.ReadStruct(new(ua.NodeID))
	buf.ReadUint8()
	buf.ReadUint32()
	policyURI := buf.ReadString()
	certificate := buf.ReadBytes()
	signingTime := buf.ReadTime()
	keyDataLength := int(buf.ReadUint16())
	if buf.Error() != nil {
		return nil, invalid("truncated header")
	}
	if policyURI != uri {
		return nil, fmt.Errorf("%w: encrypted secret: policy %q does not match %q", errors.ErrInvalidSecurityConfig, policyURI, uri)
	}
	if subtle.ConstantTimeCompare(certificate, Thumbprint(receiverCertificate)) != 1 {
		return nil, invalid("made for another certificate")
	}

	// The three ByteStrings of the KeyData fill as few blocks of the
	// asymmetric algorithm as they can: the sender does not decide how often
	// the private key is used.
	plainLength := 4 + lengths.signing + 4 + lengths.encrypting + 4 + AESBlockSize
	blocks := (plainLength + asym.PlaintextBlockSize() - 1) / asym.PlaintextBlockSize()
	signatureLength := lengths.hash.Size()
	if keyDataLength != blocks*asym.BlockSize() || len(data)-buf.Pos() < keyDataLength+signatureLength {
		return nil, invalid("inconsistent key data")
	}
	// What is wrong with the KeyData or with the Signature is not told
	// apart: it would help to decrypt the KeyData (PKCS #1 v1.5).
	signed, signature := data[:len(data)-signatureLength], data[len(data)-signatureLength:]
	keyData, err := asym.Decrypt(buf.ReadN(keyDataLength))
	defer clear(keyData)
	keys := ua.NewBuffer(keyData)
	signingKey, encryptingKey, iv := keys.ReadBytes(), keys.ReadBytes(), keys.ReadBytes()
	if err != nil || keys.Error() != nil || keys.Pos() != len(keyData) ||
		len(signingKey) != lengths.signing || len(encryptingKey) != lengths.encrypting || len(iv) != AESBlockSize ||
		(&HMAC{Hash: lengths.hash, Secret: signingKey}).Verify(signed, signature) != nil {
		return nil, errors.ErrSignatureValidationFailed
	}
	aes := &AES{KeyLength: len(encryptingKey) * 8, IV: iv, Secret: encryptingKey}
	plain, err := aes.Decrypt(signed[buf.Pos():])
	if err != nil {
		return nil, invalid("payload is not a number of blocks")
	}
	nonce, secret, err := parseSecretPayload(plain)
	if err != nil {
		return nil, err
	}
	return &Secret{Nonce: nonce, Secret: secret, SigningTime: signingTime}, nil
}
