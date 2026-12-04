// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// limitLogBuffer is a log the server may write to concurrently.
type limitLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *limitLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestSKSAddSecurityGroupLimit: the Method AddSecurityGroup of a KeyService
// with its 256 SecurityGroups is Bad_ResourceUnavailable and makes no node; a
// warning is logged, once in limitLogInterval. RemoveSecurityGroup frees a
// place.
func TestSKSAddSecurityGroupLimit(t *testing.T) {
	h, _ := newPushModel(t)
	log := &limitLogBuffer{}
	h.srv.cfg.logger = slog.New(slog.NewTextHandler(log, nil))
	ctx := pushCaller(ua.MessageSecurityModeSignAndEncrypt)
	root := ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroups)
	add := func(name string) ua.StatusCode {
		_, st := h.addSecurityGroup(ctx, root, nil, []*ua.Variant{ua.MustVariant(name), ua.MustVariant(1000.0),
			ua.MustVariant(""), ua.MustVariant(uint32(0)), ua.MustVariant(uint32(0))})
		return st
	}
	for i := range 256 {
		require.Equal(t, ua.StatusOK, add(fmt.Sprintf("g%d", i)))
	}
	require.Empty(t, log.String())
	require.Equal(t, ua.StatusBadResourceUnavailable, add("over"))
	require.Equal(t, ua.StatusBadResourceUnavailable, add("over"))
	_, ok := h.SecurityGroupNodeID("over")
	require.False(t, ok)
	require.Equal(t, 1, strings.Count(log.String(), "SecurityGroups refused at the limits of the KeyService"), log.String())
	require.Contains(t, log.String(), "refused_total=1")

	n, ok := h.SecurityGroupNodeID("g0")
	require.True(t, ok)
	_, st := h.removeSecurityGroup(ctx, root, nil, []*ua.Variant{ua.MustVariant(n)})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, ua.StatusOK, add("over"))
	_, ok = h.SecurityGroupNodeID("over")
	require.True(t, ok)
}
