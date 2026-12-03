// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"runtime"
	"testing"

	"github.com/otfabric/go-opcua/errors"
	"github.com/stretchr/testify/require"
)

// A RenewalCertificateValidator that panics or ends its goroutine
// (runtime.Goexit) refuses the renewal: the channel closes and the refusal is
// reported, on the goroutine of Renew and on the one of a scheduled renewal.
func TestRenewal_ValidatorFails(t *testing.T) {
	for _, tt := range []struct {
		name string
		fail func()
		want error
	}{
		{"panic", func() { panic("validator") }, errors.ErrCallbackPanicked},
		{"Goexit", runtime.Goexit, errors.ErrCallbackExited},
	} {
		t.Run(tt.name+"/Renew", func(t *testing.T) {
			p := newCovPair(t, covECC, covOpts{tweakClient: func(c *Config) {
				c.RenewalCertificateValidator = func([]byte) error { tt.fail(); return nil }
			}})
			done := make(chan error, 1)
			go func() {
				// done stays empty when the goroutine ends.
				err := p.client.Renew(context.Background())
				done <- err
			}()
			require.ErrorIs(t, <-p.clientErrs, tt.want)
			requireDisconnected(t, p.client)
			<-p.srvDone
			if tt.want == errors.ErrCallbackPanicked {
				require.ErrorIs(t, <-done, tt.want)
			} else {
				require.Empty(t, done)
			}
			require.Error(t, p.tryRead(context.Background(), 1))
		})
		t.Run(tt.name+"/Scheduled", func(t *testing.T) {
			p := newCovPair(t, covECC, covOpts{tweakClient: func(c *Config) {
				c.Lifetime = 400
				c.RenewalCertificateValidator = func([]byte) error { tt.fail(); return nil }
			}})
			require.ErrorIs(t, <-p.clientErrs, tt.want)
			requireDisconnected(t, p.client)
			<-p.srvDone
		})
	}
}
