// SPDX-License-Identifier: MIT

//go:build unix

package uasc

import (
	"context"
	"crypto/rand"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// The benchmarks of this file measure the asymmetric work a server does for
// one OpenSecureChannel request, and for the signatures of CreateSession and
// ActivateSession, per security policy. They are the measurements behind the
// default of the server's WithHandshakeRate.
//
//	go test -run '^$' -bench 'BenchmarkServer(OpenSecureChannel|SessionSignatures)' -benchtime 200x ./uasc/
//
// The requests are recorded once from a real client and replayed to fresh
// server channels, so that only the server's work is timed: decrypting and
// verifying the request, deriving the keys, signing and encrypting the
// response. The validation of the client certificate against a trust list is
// not part of it (the channel has no validator).

// benchPolicies are the policies measured, each with SignAndEncrypt.
var benchPolicies = []covPolicy{
	{"Basic256Sha256", ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt, ""},
	{"Aes128_Sha256_RsaOaep", ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.MessageSecurityModeSignAndEncrypt, ""},
	{"Aes256_Sha256_RsaPss", ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSignAndEncrypt, ""},
	{"ECC_nistP256", ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt, testpki.CurveP256},
	{"ECC_nistP384", ua.SecurityPolicyURIECCNistP384, ua.MessageSecurityModeSignAndEncrypt, testpki.CurveP384},
	{"ECC_brainpoolP256r1", ua.SecurityPolicyURIECCBrainpoolP256r1, ua.MessageSecurityModeSignAndEncrypt, testpki.CurveBrainpoolP256r1},
	{"ECC_brainpoolP384r1", ua.SecurityPolicyURIECCBrainpoolP384r1, ua.MessageSecurityModeSignAndEncrypt, testpki.CurveBrainpoolP384r1},
	{"ECC_curve25519", ua.SecurityPolicyURIECCCurve25519, ua.MessageSecurityModeSignAndEncrypt, testpki.CurveEd25519},
	{"ECC_curve448", ua.SecurityPolicyURIECCCurve448, ua.MessageSecurityModeSignAndEncrypt, testpki.CurveEd448},
}

// benchConfigs returns the client and server channel configurations of pol.
func benchConfigs(tb testing.TB, pol covPolicy) (clientCfg, serverCfg *Config) {
	tb.Helper()
	pki, err := testpki.Get()
	if err != nil {
		tb.Fatal(err)
	}
	clientCfg = &Config{SecurityPolicyURI: pol.uri, SecurityMode: pol.mode, RequestTimeout: 10 * time.Second, Lifetime: 600_000, Logger: testLogger}
	serverCfg = &Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone, RequestTimeout: 10 * time.Second, Lifetime: 600_000, Logger: testLogger}
	if pol.curve == "" {
		clientCfg.Certificate, clientCfg.LocalPrivateKey, clientCfg.RemoteCertificate = pki.ClientCert, pki.ClientKey, pki.ServerCert
		serverCfg.Certificate, serverCfg.LocalPrivateKey = pki.ServerCert, pki.ServerKey
		return clientCfg, serverCfg
	}
	c, s := pki.ECC.Client[pol.curve], pki.ECC.Server[pol.curve]
	clientCfg.Certificate, clientCfg.LocalPrivateKey, clientCfg.RemoteCertificate = c.Cert, c.Key, s.Cert
	serverCfg.Certificate, serverCfg.LocalPrivateKey = s.Cert, s.Key
	return clientCfg, serverCfg
}

// benchConnect returns both ends of a new UACP connection to ln.
func benchConnect(tb testing.TB, ln *uacp.Listener) (client, server *uacp.Conn) {
	tb.Helper()
	ctx := context.Background()
	type result struct {
		c   *uacp.Conn
		err error
	}
	accepted := make(chan result, 1)
	go func() {
		c, err := ln.Accept(ctx)
		accepted <- result{c, err}
	}()
	client, err := (&uacp.Dialer{}).Dial(ctx, "opc.tcp://"+ln.Addr().String())
	if err != nil {
		tb.Fatal(err)
	}
	r := <-accepted
	if r.err != nil {
		tb.Fatal(r.err)
	}
	return client, r.c
}

// recordOpenSecureChannel opens a channel with pol from a real client and
// renews it once, through a relay that records what the client sends. It
// returns the OpenSecureChannel messages of the issue and of the renewal, as
// they are on the wire.
func recordOpenSecureChannel(tb testing.TB, ln *uacp.Listener, pol covPolicy) (issue, renew []byte) {
	tb.Helper()
	clientCfg, serverCfg := benchConfigs(tb, pol)

	cconn, relayIn := benchConnect(tb, ln)
	relayOut, sconn := benchConnect(tb, ln)
	server, err := NewServerSecureChannel(ln.Endpoint(), sconn, serverCfg, make(chan error, 1), 7, 1, 9)
	if err != nil {
		tb.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for msg := server.Receive(context.Background()); msg.Err == nil; msg = server.Receive(context.Background()) {
		}
	})
	var mu sync.Mutex
	var opens [][]byte
	wg.Go(func() {
		for {
			b, err := relayIn.Receive()
			if err != nil {
				_ = relayOut.Close()
				return
			}
			if string(b[:3]) == "OPN" {
				mu.Lock()
				opens = append(opens, b)
				mu.Unlock()
			}
			if _, err := relayOut.Write(b); err != nil {
				return
			}
		}
	})
	wg.Go(func() {
		for {
			b, err := relayOut.Receive()
			if err != nil {
				_ = relayIn.Close()
				return
			}
			if _, err := relayIn.Write(b); err != nil {
				return
			}
		}
	})

	client, err := NewSecureChannel(ln.Endpoint(), cconn, clientCfg, make(chan error, 16))
	if err != nil {
		tb.Fatal(err)
	}
	if err := client.Open(context.Background()); err != nil {
		tb.Fatal(err)
	}
	if err := client.Renew(context.Background()); err != nil {
		tb.Fatal(err)
	}
	_ = client.Close()
	_ = cconn.Close()
	_ = sconn.Close()
	wg.Wait()
	_ = server.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(opens) != 2 {
		tb.Fatalf("recorded %d OpenSecureChannel messages, want 2", len(opens))
	}
	return opens[0], opens[1]
}

// processCPU returns the CPU time this process has used. The benchmarks
// report it per operation as cpu-ns/op next to ns/op: on a machine that is
// busy with other work the wall time of an operation grows, its CPU time
// hardly.
func processCPU() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// replay has a new server channel receive the messages, the last one timed.
// It returns the CPU time of the timed one.
func replay(b *testing.B, ln *uacp.Listener, serverCfg *Config, msgs ...[]byte) time.Duration {
	var cpu time.Duration
	b.StopTimer()
	cconn, sconn := benchConnect(b, ln)
	cfg := *serverCfg
	server, err := NewServerSecureChannel(ln.Endpoint(), sconn, &cfg, make(chan error, 1), 7, 1, 9)
	if err != nil {
		b.Fatal(err)
	}
	for i, m := range msgs {
		if _, err := cconn.Write(m); err != nil {
			b.Fatal(err)
		}
		last := i == len(msgs)-1
		if last {
			cpu = processCPU()
			b.StartTimer()
		}
		msg := server.Receive(context.Background())
		if last {
			b.StopTimer()
			cpu = processCPU() - cpu
		}
		if msg.Err != nil {
			b.Fatal(msg.Err)
		}
		// The response is read so that the socket never fills up.
		if _, err := cconn.Receive(); err != nil {
			b.Fatal(err)
		}
	}
	_ = cconn.Close()
	_ = server.Close()
	_ = sconn.Close()
	b.StartTimer()
	return cpu
}

// BenchmarkServerOpenSecureChannel measures the server's work for one
// OpenSecureChannel request that issues a token, and for one that renews it.
func BenchmarkServerOpenSecureChannel(b *testing.B) {
	ln, err := uacp.Listen(context.Background(), covEndpoint, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	for _, pol := range benchPolicies {
		issue, renew := recordOpenSecureChannel(b, ln, pol)
		_, serverCfg := benchConfigs(b, pol)
		b.Run(pol.name+"/issue", func(b *testing.B) {
			b.ReportAllocs()
			var cpu time.Duration
			for b.Loop() {
				cpu += replay(b, ln, serverCfg, issue)
			}
			b.ReportMetric(float64(cpu)/float64(b.N), "cpu-ns/op")
		})
		b.Run(pol.name+"/renew", func(b *testing.B) {
			b.ReportAllocs()
			var cpu time.Duration
			for b.Loop() {
				cpu += replay(b, ln, serverCfg, issue, renew)
			}
			b.ReportMetric(float64(cpu)/float64(b.N), "cpu-ns/op")
		})
	}
}

// benchSink keeps the results of the signature benchmarks alive.
var benchSink []byte

// BenchmarkServerSessionSignatures measures the server's signature work of
// CreateSession (signing the client certificate and nonce) and of
// ActivateSession (verifying the client signature).
func BenchmarkServerSessionSignatures(b *testing.B) {
	for _, pol := range benchPolicies {
		clientCfg, serverCfg := benchConfigs(b, pol)
		serverCfg.SecurityPolicyURI, serverCfg.SecurityMode = pol.uri, pol.mode
		serverCfg.RemoteCertificate = clientCfg.Certificate
		srv := NewCryptoChannel(serverCfg)
		cli := NewCryptoChannel(clientCfg)
		clientNonce, serverNonce := make([]byte, 32), make([]byte, 32)
		_, _ = rand.Read(clientNonce)
		_, _ = rand.Read(serverNonce)
		b.Run(pol.name+"/CreateSession", func(b *testing.B) {
			b.ReportAllocs()
			cpu := processCPU()
			defer func() { b.ReportMetric(float64(processCPU()-cpu)/float64(b.N), "cpu-ns/op") }()
			for b.Loop() {
				sig, _, err := srv.NewCreateSessionSignature(clientCfg.Certificate, clientNonce, serverNonce)
				if err != nil {
					b.Fatal(err)
				}
				benchSink = sig
			}
		})
		sig, _, err := cli.NewActivateSessionSignature(serverCfg.Certificate, serverNonce, clientNonce)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(pol.name+"/ActivateSession", func(b *testing.B) {
			b.ReportAllocs()
			cpu := processCPU()
			defer func() { b.ReportMetric(float64(processCPU()-cpu)/float64(b.N), "cpu-ns/op") }()
			for b.Loop() {
				if err := srv.VerifyActivateSessionSignature(clientCfg.Certificate, serverNonce, clientNonce, sig); err != nil {
					b.Fatal(err)
				}
			}
			benchSink = sig
		})
	}
}
