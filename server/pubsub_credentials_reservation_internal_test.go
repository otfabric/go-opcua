package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestManagedCredentials_OffLock: the save function runs in the reservation of
// the KeyCredentials without a lock of them, and the Methods that wait for the
// reservation end their wait with the context of the call, without a change.
func TestManagedCredentials_OffLock(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	var saves int
	var s *Server
	s, err = New(EndPoint("localhost", 0), Certificate(p.ServerCert), PrivateKey(p.ServerKey),
		EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		WithPubSub(nil), WithAccessController(NewRBACAccessController(nil)),
		WithManagedKeyCredentials(func(context.Context, []KeyCredential) error {
			saves++
			k := s.cfg.keyCredentials
			for name, mu := range map[string]*sync.Mutex{"KeyCredentials": &k.mu, "server": &s.mu, "service": &s.serviceMu, "model": &s.ps.mu} {
				require.True(t, mu.TryLock(), "save runs without the lock of the %s", name)
				mu.Unlock()
			}
			require.True(t, k.change.held)
			return nil
		}, KeyCredential{Name: "c", KeyCredential: pubsub.KeyCredential{ResourceURI: "urn:r", ProfileURI: "urn:p", EndpointURLs: []string{"mqtts://b"}}}))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	require.NoError(t, s.BuildPubSubModel())
	ctx, _ := adminCtx(s)
	k := s.cfg.keyCredentials
	obj := k.creds[0].comp.obj.ID()

	_, sc, _ := credentialCall(t, ctx, s, credentialFolder, createCredential, "d", "urn:r2", "urn:p", []string{"mqtts://b"})
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, 1, saves)

	ended, cancel := context.WithCancel(ctx)
	cancel()
	k.change.hold()
	_, sc, _ = credentialCall(t, ended, s, credentialFolder, createCredential, "e", "urn:r3", "urn:p", []string{"mqtts://b"})
	require.Equal(t, ua.StatusBadTimeout, sc)
	_, sc, _ = credentialCall(t, ended, s, obj, getEncryptingKey, "", "")
	require.Equal(t, ua.StatusBadTimeout, sc)
	_, sc, _ = credentialCall(t, ended, s, obj, updateCredential, "u", []byte("no"), "", "")
	require.Equal(t, ua.StatusBadTimeout, sc)
	_, sc, _ = credentialCall(t, ended, s, obj, deleteCredential)
	require.Equal(t, ua.StatusBadTimeout, sc)
	require.Equal(t, 1, saves)
	require.Len(t, k.creds, 2)

	// SetKeyCredential waits for the reservation.
	set := make(chan error, 1)
	go func() { set <- s.SetKeyCredential("c", "u", "s") }()
	require.Eventually(t, func() bool {
		k.change.mu.Lock()
		defer k.change.mu.Unlock()
		return len(k.change.waiters) == 1
	}, 10*time.Second, time.Millisecond)
	k.change.end()
	require.NoError(t, <-set)
	require.Equal(t, "s", s.KeyCredentials("urn:r")[0].Secret)
}
