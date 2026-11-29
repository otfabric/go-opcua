// SPDX-License-Identifier: MIT

package uapolicy

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
)

var rsaSecretTime = time.Unix(1700000000, 0).UTC()

// rsaSecretReceiver returns the key and the certificate of a receiver.
func rsaSecretReceiver(t testing.TB) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return key, der
}

func rsaSecretPolicies() []string {
	return []string{
		ua.SecurityPolicyURIBasic128Rsa15,
		ua.SecurityPolicyURIBasic256,
		ua.SecurityPolicyURIBasic256Sha256,
		ua.SecurityPolicyURIAes128Sha256RsaOaep,
		ua.SecurityPolicyURIAes256Sha256RsaPss,
	}
}

func TestRSASecret_RoundTrip(t *testing.T) {
	key, cert := rsaSecretReceiver(t)
	nonce := bytes.Repeat([]byte{7}, 32)
	for _, uri := range rsaSecretPolicies() {
		t.Run(uri[strings.IndexByte(uri, '#')+1:], func(t *testing.T) {
			for _, n := range []int{0, 1, 5, 6, 7, 15, 16, 17, 64, 65, 4096} {
				secret := bytes.Repeat([]byte{byte(n), 0xa5}, n)[:n]
				data, err := EncryptRSASecret(uri, cert, nonce, secret, rsaSecretTime)
				require.NoError(t, err)
				require.True(t, IsRSASecret(data))
				require.Equal(t, []byte{0x01, 0x00, 0x89, 0x44, 1}, data[:5], "TypeId i=17545, EncodingMask")
				require.Equal(t, uint32(len(data)-9), binary.LittleEndian.Uint32(data[5:]))

				got, err := DecryptRSASecret(uri, key, cert, data)
				require.NoError(t, err)
				require.Equal(t, secret, got.Secret)
				require.Equal(t, nonce, got.Nonce)
				require.Empty(t, got.Certificate)
				require.True(t, got.SigningTime.Equal(rsaSecretTime))

				// Every secret has its own keys.
				again, err := EncryptRSASecret(uri, cert, nonce, secret, rsaSecretTime)
				require.NoError(t, err)
				require.NotEqual(t, data, again)
			}
		})
	}
}

// TestRSASecret_Layout decrypts a secret by hand: it pins the layout of Part
// 4 §7.40.2.4 down.
func TestRSASecret_Layout(t *testing.T) {
	key, cert := rsaSecretReceiver(t)
	nonce := bytes.Repeat([]byte{7}, 32)
	uri := ua.SecurityPolicyURIAes256Sha256RsaPss
	// A chain: the hash is the one of the leaf.
	data, err := EncryptRSASecret(uri, append(append([]byte{}, cert...), cert...), nonce, []byte("s3cret"), rsaSecretTime)
	require.NoError(t, err)

	buf := ua.NewBuffer(data[9:])
	require.Equal(t, uri, buf.ReadString())
	hash := sha1.Sum(cert)
	require.Equal(t, hash[:], buf.ReadBytes())
	require.True(t, buf.ReadTime().Equal(rsaSecretTime))
	keyDataLength := int(buf.ReadUint16())
	require.Equal(t, 256, keyDataLength)
	keyData, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, buf.ReadN(keyDataLength), nil)
	require.NoError(t, err)
	kd := ua.NewBuffer(keyData)
	signingKey, encryptingKey, iv := kd.ReadBytes(), kd.ReadBytes(), kd.ReadBytes()
	require.Len(t, signingKey, 32)
	require.Len(t, encryptingKey, 32)
	require.Len(t, iv, 16)
	require.Zero(t, kd.Len())

	signed, signature := data[:len(data)-32], data[len(data)-32:]
	h := hmac.New(sha256.New, signingKey)
	h.Write(signed)
	require.Equal(t, h.Sum(nil), signature)

	payload := append([]byte{}, signed[9+buf.Pos():]...)
	block, err := aes.NewCipher(encryptingKey)
	require.NoError(t, err)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(payload, payload)
	body := ua.NewBuffer(payload)
	require.Equal(t, nonce, body.ReadBytes())
	require.Equal(t, []byte("s3cret"), body.ReadBytes())
	// Data.Length 48: no padding needed, but the secret is shorter than a
	// block.
	require.Equal(t, bytes.Repeat([]byte{16}, 16), body.ReadN(16))
	require.Equal(t, uint16(16), body.ReadUint16())
	require.Zero(t, body.Len())
}

// sealRSASecret makes an RsaEncryptedSecret with the parts of it the test
// wants.
func sealRSASecret(t *testing.T, key *rsa.PrivateKey, uri string, certificate, keyData, payload []byte, hmacKey []byte) []byte {
	t.Helper()
	asym, err := AsymmetricKeys(ua.SecurityPolicyURIBasic256Sha256, nil, &key.PublicKey)
	require.NoError(t, err)
	sealed, err := asym.Encrypt(keyData)
	require.NoError(t, err)
	buf := ua.NewBuffer(nil)
	buf.Write([]byte{0x01, 0x00, 0x89, 0x44, 1, 0, 0, 0, 0})
	buf.WriteString(uri)
	buf.WriteByteString(certificate)
	buf.WriteTime(rsaSecretTime)
	buf.WriteUint16(uint16(len(sealed)))
	buf.Write(sealed)
	buf.Write(payload)
	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[5:], uint32(len(out)-9+32))
	h := hmac.New(sha256.New, hmacKey)
	h.Write(out)
	return h.Sum(out)
}

func TestRSASecret_Refused(t *testing.T) {
	key, cert := rsaSecretReceiver(t)
	otherKey, otherCert := rsaSecretReceiver(t)
	uri := ua.SecurityPolicyURIBasic256Sha256
	nonce := bytes.Repeat([]byte{7}, 32)
	valid, err := EncryptRSASecret(uri, cert, nonce, []byte("s3cret"), rsaSecretTime)
	require.NoError(t, err)

	k32, iv := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16)
	keys := func(parts ...[]byte) []byte {
		b := ua.NewBuffer(nil)
		for _, p := range parts {
			b.WriteByteString(p)
		}
		return b.Bytes()
	}
	encrypt := func(plain []byte) []byte {
		out, err := (&AES{KeyLength: 256, IV: iv, Secret: k32}).Encrypt(plain)
		require.NoError(t, err)
		return out
	}
	good := ua.NewBuffer(nil)
	writeSecretPayload(good, nonce, []byte("s3cret"))
	// The hand made secret is accepted: what the others are refused for is
	// what they have different.
	thumb := Thumbprint(cert)
	got, err := DecryptRSASecret(uri, key, cert, sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv), encrypt(good.Bytes()), k32))
	require.NoError(t, err)
	require.Equal(t, []byte("s3cret"), got.Secret)

	badPadding := append([]byte{}, good.Bytes()...)
	badPadding[len(badPadding)-3]++
	for name, data := range map[string][]byte{
		"empty":                     nil,
		"clear text":                []byte("eyJhbGciOiJSUzI1NiJ9.e30.c2ln"),
		"truncated":                 valid[:len(valid)-1],
		"trailing byte":             append(append([]byte{}, valid...), 0),
		"an EccEncryptedSecret":     append([]byte{0x01, 0x00, 0x8a, 0x44}, valid[4:]...),
		"encoding mask":             append([]byte{0x01, 0x00, 0x89, 0x44, 2}, valid[5:]...),
		"truncated header":          {0x01, 0x00, 0x89, 0x44, 1, 4, 0, 0, 0, 9, 0, 0, 0},
		"another policy":            sealRSASecret(t, key, ua.SecurityPolicyURIAes256Sha256RsaPss, thumb, keys(k32, k32, iv), encrypt(good.Bytes()), k32),
		"another certificate":       sealRSASecret(t, key, uri, Thumbprint(otherCert), keys(k32, k32, iv), encrypt(good.Bytes()), k32),
		"another key":               sealRSASecret(t, otherKey, uri, thumb, keys(k32, k32, iv), encrypt(good.Bytes()), k32),
		"a block too many":          sealRSASecret(t, key, uri, thumb, append(keys(k32, k32, iv), make([]byte, 300)...), encrypt(good.Bytes()), k32),
		"too much KeyData":          sealRSASecret(t, key, uri, thumb, append(keys(k32, k32, iv), 0), encrypt(good.Bytes()), k32),
		"KeyData is no ByteStrings": sealRSASecret(t, key, uri, thumb, bytes.Repeat([]byte{0xfe}, 92), encrypt(good.Bytes()), k32),
		"short signing key":         sealRSASecret(t, key, uri, thumb, keys(k32[:31], k32, iv), encrypt(good.Bytes()), k32[:31]),
		"short encrypting key":      sealRSASecret(t, key, uri, thumb, keys(k32, k32[:16], iv), encrypt(good.Bytes()), k32),
		"short IV":                  sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv[:8]), encrypt(good.Bytes()), k32),
		"signed with another key":   sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv), encrypt(good.Bytes()), iv),
		"no payload":                sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv), nil, k32),
		"a part of a block":         sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv), encrypt(good.Bytes())[:20], k32),
		"malformed payload":         sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv), encrypt(bytes.Repeat([]byte{0x7f}, 16)), k32),
		"padding":                   sealRSASecret(t, key, uri, thumb, keys(k32, k32, iv), encrypt(badPadding), k32),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecryptRSASecret(uri, key, cert, data)
			require.Error(t, err)
		})
	}
	// Every bit of the secret is signed.
	for i := range valid {
		data := append([]byte{}, valid...)
		data[i] ^= 1
		_, err := DecryptRSASecret(uri, key, cert, data)
		require.Error(t, err, "byte %d", i)
	}
}

func TestRSASecret_Keys(t *testing.T) {
	key, cert := rsaSecretReceiver(t)
	uri := ua.SecurityPolicyURIBasic256Sha256
	for _, p := range []string{ua.SecurityPolicyURINone, ua.SecurityPolicyURIECCNistP256, "urn:unknown", ""} {
		_, err := EncryptRSASecret(p, cert, nil, nil, rsaSecretTime)
		require.ErrorIs(t, err, errors.ErrUnsupportedSecurityPolicy)
		_, err = DecryptRSASecret(p, key, cert, nil)
		require.ErrorIs(t, err, errors.ErrUnsupportedSecurityPolicy)
	}
	_, err := EncryptRSASecret(uri, []byte("no certificate"), nil, nil, rsaSecretTime)
	require.Error(t, err)

	eccKey, _ := eccTestKey(t, ua.SecurityPolicyURIECCNistP256)
	_, err = EncryptRSASecret(uri, selfSignedCert(t, eccKey), nil, nil, rsaSecretTime)
	require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig)
	for _, k := range []crypto.PrivateKey{nil, eccKey, (*rsa.PrivateKey)(nil)} {
		_, err = DecryptRSASecret(uri, k, cert, nil)
		require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	_, err = DecryptRSASecret(uri, small, cert, nil)
	require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig)

	// A public key nothing can be encrypted with.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	weak, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsa.PublicKey{N: key.N, E: 1}, key)
	require.NoError(t, err)
	_, err = EncryptRSASecret(uri, weak, nil, []byte("s3cret"), rsaSecretTime)
	require.Error(t, err)
}

func FuzzDecryptRSASecret(f *testing.F) {
	key, cert := rsaSecretReceiver(f)
	uri := ua.SecurityPolicyURIBasic256Sha256
	valid, err := EncryptRSASecret(uri, cert, []byte("nonce"), []byte("secret"), rsaSecretTime)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(valid[:40])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must not panic, whatever the input.
		secret, err := DecryptRSASecret(uri, key, cert, data)
		if err == nil && !bytes.Equal(data, valid) {
			t.Fatalf("accepted a forged secret: %x -> %q", data, secret.Secret)
		}
	})
}
