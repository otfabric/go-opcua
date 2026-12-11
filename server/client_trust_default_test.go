// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

// TestClientTrustDefault: a server without a validation of client
// certificates of its own validates against an empty trust list, which trusts
// nothing (OPC 10000-4 §6.1.3), and can be given one later;
// WithInsecureAcceptUntrustedClientCertificates restores the acceptance of
// every certificate and cannot be combined with a trust decision.
func TestClientTrustDefault(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)

	s, err := New(InsecureNoSecurity())
	require.NoError(t, err)
	require.NotNil(t, s.cfg.clientTrust, "an empty trust list")
	require.NotNil(t, s.cfg.clientCertificateValidator)
	require.Equal(t, ua.StatusBadCertificateUntrusted, s.cfg.checkClientCertificate(p.ClientCert).status())
	require.Equal(t, ua.StatusOK, s.cfg.checkClientCertificate(nil).status(), "no certificate: a channel without one")
	require.NoError(t, s.SetClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}}))
	require.Equal(t, ua.StatusOK, s.cfg.checkClientCertificate(p.ClientCert).status())

	s, err = New(InsecureNoSecurity(), WithClientCertificateValidator(func([]byte) error { return nil }), WithClientCertificateValidator(nil))
	require.NoError(t, err)
	require.NotNil(t, s.cfg.clientTrust, "a validator cleared again: the empty trust list")

	s, err = New(InsecureNoSecurity(), WithInsecureAcceptUntrustedClientCertificates())
	require.NoError(t, err)
	require.Nil(t, s.cfg.clientTrust)
	require.Nil(t, s.cfg.clientCertificateValidator, "no validation")
	require.Error(t, s.SetClientTrustList(&ua.TrustListDataType{}), "no trust list to replace")

	for name, opt := range map[string]Option{
		"trust list":      WithClientCertificateTrustList(p.ClientCert),
		"full trust list": WithClientTrustList(&ua.TrustListDataType{}),
		"validator":       WithClientCertificateValidator(func([]byte) error { return nil }),
		"push":            WithPushManagement(PushManagement{}),
	} {
		for _, opts := range [][]Option{
			{opt, WithInsecureAcceptUntrustedClientCertificates()},
			{WithInsecureAcceptUntrustedClientCertificates(), opt},
		} {
			_, err := New(append([]Option{InsecureNoSecurity()}, opts...)...)
			require.ErrorContains(t, err, "WithInsecureAcceptUntrustedClientCertificates cannot be combined", name)
		}
	}
}

// TestClientTrustDefaultWarning: Start logs a warning that names the option
// when the server accepts untrusted client certificates, and none otherwise.
func TestClientTrustDefaultWarning(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		opts []Option
		want bool
	}{
		"default":  {},
		"insecure": {opts: []Option{WithInsecureAcceptUntrustedClientCertificates()}, want: true},
	} {
		var buf lockedLog
		l := slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})})
		s, err := New(append([]Option{EndPoint("localhost", 0), InsecureNoSecurity(), WithSlogLogger(l)}, tc.opts...)...)
		require.NoError(t, err)
		require.NoError(t, s.Start(context.Background()))
		cleanup.Register(t, func() { _ = s.Close() })
		want := 0
		if tc.want {
			want = 1
		}
		require.Equal(t, want, strings.Count(buf.String(), "certificates of all clients are accepted"), name)
		require.Equal(t, tc.want, strings.Contains(buf.String(), "option=WithInsecureAcceptUntrustedClientCertificates"), name)
	}
}

// trustTestClients is the option of a server that trusts the client
// application certificates of the test PKI: the in-package form of
// testutil.TrustTestClients.
func trustTestClients(t testing.TB) Option {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	certs, crls := p.ClientTrust()
	return WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: certs, TrustedCrls: crls})
}

// lockedLog is a log written by the goroutines of a server and read by a test.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
