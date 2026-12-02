// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
)

// BenchmarkTLSHandshake measures a full TLS handshake of the opc.https and
// opc.wss listeners with an RSA-2048 and a P-256 certificate, the server's
// TLS configuration as transportTLS builds it. Client and server run in this
// process: ns/op is the time of both ends one after the other, most of it
// the server's signature. It is a measurement behind the default of
// WithHandshakeRate.
//
//	go test -run '^$' -bench BenchmarkTLSHandshake ./server/
func BenchmarkTLSHandshake(b *testing.B) {
	pki, err := testpki.Get()
	if err != nil {
		b.Fatal(err)
	}
	p256 := pki.ECC.Server[testpki.CurveP256]
	for _, c := range []struct {
		name string
		cert tls.Certificate
	}{
		{"RSA2048", tls.Certificate{Certificate: [][]byte{pki.ServerCert}, PrivateKey: pki.ServerKey}},
		{"P256", tls.Certificate{Certificate: [][]byte{p256.Cert}, PrivateKey: p256.Key}},
	} {
		leaf, err := x509.ParseCertificate(c.cert.Certificate[0])
		if err != nil {
			b.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		srvCfg := &tls.Config{Certificates: []tls.Certificate{c.cert}, MinVersion: tls.VersionTLS12}
		cliCfg := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			var state tls.ConnectionState
			for b.Loop() {
				cc, sc := net.Pipe()
				done := make(chan error, 1)
				go func() {
					tc := tls.Client(cc, cliCfg)
					done <- tc.Handshake()
				}()
				ts := tls.Server(sc, srvCfg)
				if err := ts.Handshake(); err != nil {
					b.Fatal(err)
				}
				if err := <-done; err != nil {
					b.Fatal(err)
				}
				state = ts.ConnectionState()
				// Not the TLS connections: their close_notify would wait
				// for a reader on the pipe.
				_ = cc.Close()
				_ = sc.Close()
			}
			if !state.HandshakeComplete {
				b.Fatal("no handshake")
			}
		})
	}
}
