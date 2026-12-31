// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	serverURI = "urn:otfabric:benchmarks:server"
	clientURI = "urn:otfabric:benchmarks:client"
)

// makePKI writes the certificates and keys of the server and the clients to
// dir. They are made for the measurement and trusted by nobody else.
func makePKI(dir string) error {
	for name, uri := range map[string]string{"server": serverURI, "client": clientURI} {
		if err := makeCertificate(filepath.Join(dir, name), name, uri); err != nil {
			return err
		}
	}
	return nil
}

func makeCertificate(file, name, uri string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	appURI, err := url.Parse(uri)
	if err != nil {
		return err
	}
	keyID := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	t := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "benchmarks " + name},
		SubjectKeyId:          keyID[:],
		AuthorityKeyId:        keyID[:],
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		URIs:                  []*url.URL{appURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(file+".key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
}

func readKeyPair(file string) (*x509.Certificate, *rsa.PrivateKey, error) {
	c, err := os.ReadFile(file + ".crt")
	if err != nil {
		return nil, nil, err
	}
	k, err := os.ReadFile(file + ".key")
	if err != nil {
		return nil, nil, err
	}
	cb, _ := pem.Decode(c)
	kb, _ := pem.Decode(k)
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
	return cert, key, err
}
