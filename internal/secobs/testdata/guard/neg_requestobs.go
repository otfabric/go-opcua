// SPDX-License-Identifier: MIT

package fixture

import "context"

// withRequestObs attaches observation to every request.
func (s *Server) withRequestObs(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestObsKey{}, &requestObs{srv: s})
}

// Handle builds without testing what the request carries.
func (s *Server) Handle(ctx context.Context) {
	ctx = s.withRequestObs(ctx) // want "withRequestObs -> neg_requestobs.go:9 observation context literal"
	o := requestObsOf(ctx)
	o.srv.security(SecurityEvent{Kind: "decision", Keys: o.keys}) // want "exported Server.Handle builds"
}
