// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestDecideClientCertificate: the ClientCertificateValidator of the
// application decides through the decision executor and fails closed.
func TestDecideClientCertificate(t *testing.T) {
	s := newTestServer()
	s.cbExecOnce.Do(func() {
		b := callback.DefaultBudgets()
		a := b[callback.Authorization]
		a.Limit = 20 * time.Millisecond
		b[callback.Authorization] = a
		s.cbExec = callback.New(callback.NewAccount(b), callback.Config{})
	})
	cleanup.Register(t, func() { _ = s.cbExec.Close(context.Background()) })
	release := make(chan struct{})
	cleanup.Register(t, func() { close(release) })
	refused := errors.New("refused")
	for name, x := range map[string]struct {
		v    ClientCertificateValidator
		want error
	}{
		"accepts":  {func([]byte) error { return nil }, nil},
		"refuses":  {func([]byte) error { return refused }, refused},
		"panics":   {func([]byte) error { panic("validator") }, ua.StatusBadInternalError},
		"exits":    {func([]byte) error { runtime.Goexit(); return nil }, ua.StatusBadInternalError},
		"too late": {func([]byte) error { <-release; return nil }, ua.StatusBadSecurityChecksFailed},
	} {
		s.cfg.clientCertificateValidator = x.v
		require.Equal(t, x.want, s.decideClientCertificate([]byte("der")).err, name)
	}
}
