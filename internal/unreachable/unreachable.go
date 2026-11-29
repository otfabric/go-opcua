// SPDX-License-Identifier: MIT

// Package unreachable marks the error of a request that did not reach the
// server because no connection to it could be made. Where every request
// connects (opc.https, UA JSON) that is how a server that is away shows.
package unreachable

import (
	"errors"
	"net"
)

// Err is in the chain of an error Mark marked.
var Err = errors.New("server not reached")

// Mark returns err, marked when cause is the failure to connect. It does not
// put cause in the chain.
func Mark(err, cause error) error {
	var op *net.OpError
	if !errors.As(cause, &op) || op.Op != "dial" {
		return err
	}
	return &marked{err}
}

type marked struct{ err error }

func (m *marked) Error() string   { return m.err.Error() }
func (m *marked) Unwrap() []error { return []error{m.err, Err} }
