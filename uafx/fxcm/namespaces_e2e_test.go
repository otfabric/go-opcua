// SPDX-License-Identifier: MIT

package fxcm_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// TestNamespaceArrayLimit: a run on a server with a NamespaceArray of more than
// 512 entries or 32 KiB fails before it calls anything.
func TestNamespaceArrayLimit(t *testing.T) {
	t.Parallel()
	for name, uris := range map[string]func() []string{
		"entries": func() (out []string) {
			for i := range 512 {
				out = append(out, fmt.Sprintf("urn:x:%d", i))
			}
			return out
		},
		"bytes": func() []string { return []string{"urn:" + strings.Repeat("x", 32<<10)} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := buildAC(t, "a", fxserver.ConnectionOptions{}, "", 0, func(srv *server.Server) {
				for _, u := range append([]string{"urn:go-opcua:fxcm:a"}, uris()...) {
					server.NewNodeNameSpace(srv, u)
				}
			})
			b := newAC(t, "b", fxserver.ConnectionOptions{})
			events := &eventLog{}
			m := newManager(t, fxcm.Options{Observer: events, Store: &fxstore.MemoryStore{}})
			cleanup.Register(t, func() { _ = m.Close() })
			cfg, err := m.Add(e2eConf(t, "Set", a, b))
			require.NoError(t, err)
			res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
			require.Equal(t, fxcm.StateError, res.State)
			require.NotEmpty(t, res.Failures)
			assert.Equal(t, uafx.FxErrorResolvingNamespacesError, res.Failures[0].FxError, "%+v", res.Failures)
			assert.Equal(t, ua.StatusBadEncodingLimitsExceeded, res.Failures[0].Status)
			assert.Empty(t, events.of(fxcm.EventCall))
			assert.Empty(t, a.endpoints())
		})
	}
}
