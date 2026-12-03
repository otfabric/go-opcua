// SPDX-License-Identifier: MIT

package fixture

import "context"

// withRequestObs attaches observation to a request only with an observer.
func (s *Server) withRequestObs(ctx context.Context) context.Context {
	if s.secq == nil {
		return ctx
	}
	return context.WithValue(ctx, requestObsKey{}, &requestObs{srv: s})
}

// Handle builds when the request carries observation.
func (s *Server) Handle(ctx context.Context) {
	ctx = s.withRequestObs(ctx)
	if o := requestObsOf(ctx); o != nil {
		o.srv.security(SecurityEvent{Kind: "decision", Keys: o.keys})
	}
	s.decision(ctx)
}

func (s *Server) decision(ctx context.Context) {
	o := requestObsOf(ctx)
	if o == nil {
		return
	}
	s.security(SecurityEvent{Kind: "decision", Keys: o.keys})
}
