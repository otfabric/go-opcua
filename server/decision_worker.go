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
//
// The decisions have an executor of their own (workerDecisionBudget), apart
// from the ClientCertificateValidator and the authorization stages of
// event delivery, sized above what the sampling and publishing ask at a
// time: a reservation is refused only while a session has
// workerDecisionsPerSession decisions running, which an application that
// does not return causes.
func (s *Server) decideOffWorker(sess *session, what string, decide func(context.Context) ua.StatusCode) workerDecision {
	if !s.asksApplication() {
		return workerDecision{st: decide(context.Background())}
	}
	ch := make(chan ua.StatusCode, 1)
	o := s.workerDecisions().Do(context.Background(), callback.Authorization, what, sessionKey(sess), func(ctx context.Context) error {
		ch <- decide(context.WithValue(ctx, workerDecisionKey{}, what))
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

// The budget of the decisions asked off the workers.
const (
	workerDecisionWorkers     = 256
	workerDecisionsPerSession = 64
)

// workerDecisions returns the executor of decideOffWorker, made when first
// needed and again after closeWorkerDecisions.
func (s *Server) workerDecisions() *callback.Executor {
	s.wdMu.Lock()
	defer s.wdMu.Unlock()
	if s.wdExec == nil {
		b := callback.DefaultBudgets()
		b[callback.Authorization] = callback.Budget{Workers: workerDecisionWorkers, PerResource: workerDecisionWorkers,
			PerSession: workerDecisionsPerSession, Limit: b[callback.Authorization].Limit}
		s.wdExec = callback.New(callback.NewAccount(b), callback.Config{})
	}
	return s.wdExec
}

// closeWorkerDecisions closes the executor of decideOffWorker within ctx;
// a restarted server makes a new one.
func (s *Server) closeWorkerDecisions(ctx context.Context) {
	s.wdMu.Lock()
	e := s.wdExec
	s.wdExec = nil
	s.wdMu.Unlock()
	if e != nil {
		_ = e.Close(ctx)
	}
}

// What a decision off a worker is asked for: the resource of the executor,
// and the value of workerDecisionKey in the context of the decision.
const (
	accessOnSample       = "sampling a monitored item"
	accessOnPublish      = "publishing a monitored item"
	accessOnEventPublish = "publishing an event"
	accessOnModify       = "modifying a monitored item"
	accessOnChange       = "the access rights of a monitored item changed"
)

// workerDecisionKey is the key of what a decision off a worker is for, in
// its context.
type workerDecisionKey struct{}
