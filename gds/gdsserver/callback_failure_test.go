// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"crypto/x509"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
)

// Ways an application callback fails.
const (
	callbackReturns int32 = iota
	callbackPanics
	callbackExits // runtime.Goexit
)

// fail makes a callback of the application fail as mode says.
func fail(mode int32) {
	switch mode {
	case callbackPanics:
		panic("test: callback panics")
	case callbackExits:
		runtime.Goexit()
	}
}

// calledFrom reports whether the function name (a suffix of its full name)
// is on the stack of the caller.
func calledFrom(name string) bool {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, name) {
			return true
		}
		if !more {
			return false
		}
	}
}

// TestFinishRequest_CallbackFails checks that a Config.SelfAdmin or a
// Config.Now that panics or ends its goroutine during FinishRequest leaves
// the GDS usable: the lock is released, the request can be completed later
// and Close returns.
func TestFinishRequest_CallbackFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		in   string // the function the callback fails in
		mode int32
	}{
		{"SelfAdmin panics", "(*GDS).startIssuing", callbackPanics},
		{"SelfAdmin exits", "(*GDS).startIssuing", callbackExits},
		{"Now panics while issuing", "(*GDS).issue", callbackPanics},
		{"Now exits while issuing", "(*GDS).issue", callbackExits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			check := func() {
				if armed.Load() && calledFrom(tc.in) {
					fail(tc.mode)
				}
			}
			e := newEnv(t, Config{
				SelfAdmin: func(*gds.ApplicationRecord, *x509.Certificate) bool {
					check()
					return true
				},
				Now: func() time.Time {
					check()
					return time.Now()
				},
			})
			ctx := ctxT(t)
			appID := e.registerClient()
			reqID, err := e.anonymous().StartNewKeyPairRequest(ctx, appID, nil)
			require.NoError(t, err)
			require.NoError(t, e.gds.ApproveRequest(ctx, e.gds.RequestID(reqID), true))

			armed.Store(true)
			short, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, err = e.anonymous().FinishRequest(short, appID, reqID)
			cancel()
			require.Error(t, err)
			armed.Store(false)

			// The GDS still answers, and the request was not left as being
			// issued.
			_, err = e.anonymous().FindApplications(ctx, testClientURI)
			require.NoError(t, err)
			res, err := e.anonymous().FinishRequest(ctx, appID, reqID)
			require.NoError(t, err)
			require.NotEmpty(t, res.Certificate)

			closed := make(chan struct{})
			go func() { e.gds.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("GDS.Close did not return")
			}
		})
	}
}
