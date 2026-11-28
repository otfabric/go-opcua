// SPDX-License-Identifier: MIT

package gdsmethod

import (
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// pack returns the arguments of m (the output arguments if output) with
// values, the fields of a generated Input or Output type. The fields have
// the Go types of the declared arguments, so an error is a fault of the
// generated code: pack panics.
func pack(m *uamethod.Method, output bool, values ...any) []*ua.Variant {
	args, err := m.PackArguments(output, values...)
	if err != nil {
		panic(err)
	}
	return args
}
