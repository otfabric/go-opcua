// SPDX-License-Identifier: MIT

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// TestSameUser covers who may take over the subscriptions of a session with
// TransferSubscriptions (Part 4 §5.14.7.1).
//
// Regression: the service handed any subscription to any session that asked
// for it by id; then that of an anonymous session to any other one of the same
// certificate, or of none.
func TestSameUser(t *testing.T) {
	user := func(name string) *session {
		return &session{identityToken: &ua.UserNameIdentityToken{UserName: name}}
	}
	cert := func(user, app string) *session {
		return &session{identityToken: &ua.X509IdentityToken{CertificateData: []byte(user)}, remoteCertificate: []byte(app)}
	}
	anonOver := func(mode ua.MessageSecurityMode, app string) *session {
		s := &session{identityToken: &ua.AnonymousIdentityToken{}, applicationURI: app}
		s.channel.Store(uasc.NewCryptoChannel(&uasc.Config{SecurityMode: mode}))
		return s
	}
	anon := func(app string) *session { return anonOver(ua.MessageSecurityModeSign, app) }
	const none, encrypt = ua.MessageSecurityModeNone, ua.MessageSecurityModeSignAndEncrypt
	subject := func(names ...string) []byte {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		var name pkix.Name
		for _, n := range names {
			name.ExtraNames = append(name.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: n})
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name}, &x509.Certificate{}, key.Public(), key)
		require.NoError(t, err)
		return der
	}
	x509User := func(cert []byte) *session {
		return &session{identityToken: &ua.X509IdentityToken{CertificateData: cert}}
	}
	mallory := subject("mallory")
	issued := func(user, app string) *session {
		s := &session{identityToken: &ua.IssuedIdentityToken{TokenData: []byte("differs per session")}, remoteCertificate: []byte(app)}
		s.issued.key = user
		return s
	}
	alice := user("alice")

	tests := []struct {
		name     string
		from, to *session
		want     bool
	}{
		{"same user name", alice, user("alice"), true},
		{"other user name", alice, user("bob"), false},
		{"user name to anonymous", alice, anon(""), false},
		{"anonymous to user name", anon(""), alice, false},
		{"same user certificate, other application", cert("u1", "app1"), cert("u1", "app2"), true},
		{"other user certificate", cert("u1", "app1"), cert("u2", "app1"), false},
		{"renewed user certificate, same subject", x509User(subject("alice")), x509User(subject("alice")), true},
		{"user certificate of another subject", x509User(subject("alice")), x509User(subject("bob")), false},
		{"user certificate with one subject name in common", x509User(subject("bob", "alice")), x509User(subject("alice")), false},
		{"user certificates without subject", x509User(subject()), x509User(subject()), false},
		{"same user certificate", x509User(mallory), x509User(mallory), true},
		{"user name of a subject", user("CN=alice"), x509User(subject("alice")), false},
		{"anonymous, same application", anon("app1"), anon("app1"), true},
		{"anonymous, same application, encrypted", anonOver(encrypt, "app1"), anon("app1"), true},
		{"anonymous, other application", anon("app1"), anon("app2"), false},
		{"anonymous, no application", anon(""), anon(""), false},
		{"anonymous, no security", anonOver(none, "app1"), anonOver(none, "app1"), false},
		{"anonymous, no security any more", anon("app1"), anonOver(none, "app1"), false},
		{"anonymous, no security before", anonOver(none, "app1"), anon("app1"), false},
		{"anonymous without channel", &session{applicationURI: "app1"}, anon("app1"), false},
		{"issued token, same owner", issued("alice", "app1"), issued("alice", "app1"), true},
		{"issued token, same owner, other application", issued("alice", "app1"), issued("alice", "app2"), true},
		{"issued token, other owner, same application", issued("alice", "app1"), issued("bob", "app1"), false},
		{"issued token, unknown owner, same application", issued("", "app1"), issued("", "app1"), false},
		{"issued token to anonymous", issued("alice", "app1"), anon("app1"), false},
		{"no owner", nil, alice, false},
		{"no session", alice, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, sameUser(tt.from, tt.to))
		})
	}
}

// asAlice makes sess a session of the user alice, who may take over her
// subscriptions without message security.
func asAlice(sess *session) {
	sess.setIdentity(&ua.UserNameIdentityToken{UserName: "alice"}, issuedUser{}, time.Time{}, func() {})
}
