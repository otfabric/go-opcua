// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// workerDecision is the result of a decision asked off an essential worker.
type workerDecision struct {
	st     ua.StatusCode
	exited bool // the application code ended its goroutine (runtime.Goexit)
}

// decideOffWorker runs decide, which asks the application (an
// AccessController, an OperationGuard), through the authorization executor
// of the server for a worker that must not wait for it: the sampling of the
// monitored items and the publishing of their notifications (§4
// authorization). The worker waits at most the execution limit of the
// category. A decision that panics, does not return in time or finds no
// free reservation is Bad_UserAccessDenied (fail closed); one that ends its
// goroutine is Bad_InternalError and reported as exited. A late answer is
// discarded. Without a decision of the application, decide runs on the
// worker.
func (s *Server) decideOffWorker(sess *session, what string, decide func(context.Context) ua.StatusCode) workerDecision {
	if !s.asksApplication() {
		return workerDecision{st: decide(context.Background())}
	}
	ch := make(chan ua.StatusCode, 1)
	o := s.callbacks().Do(context.Background(), callback.Authorization, what, sessionKey(sess), func(ctx context.Context) error {
		ch <- decide(ctx)
		return nil
	})
	switch o.Kind {
	case callback.Done:
		return workerDecision{st: <-ch}
	case callback.Exited:
		return workerDecision{st: ua.StatusBadInternalError, exited: true}
	case callback.Panicked:
		return workerDecision{st: ua.StatusBadUserAccessDenied}
	default:
		s.cfg.logger.Warn("the application did not decide in time; access is denied", "what", what, "outcome", o.Kind.String())
		return workerDecision{st: ua.StatusBadUserAccessDenied}
	}
}
