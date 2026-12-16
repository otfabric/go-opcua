// SPDX-License-Identifier: MIT

package server

import "github.com/otfabric/go-opcua/internal/spacehook"

func init() {
	spacehook.Space = func(srv any, idx int) (any, error) { return srv.(*Server).space(idx) }
}
