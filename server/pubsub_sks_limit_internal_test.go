// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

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
	h.srv.cfg.logger = callback.NewLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(log, nil)}))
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
	require.Equal(t, 1, strings.Count(log.String(), "SKS configuration refused at the limits of the KeyService"), log.String())
	require.Contains(t, log.String(), "refused_total=1")

	n, ok := h.SecurityGroupNodeID("g0")
	require.True(t, ok)
	_, st := h.removeSecurityGroup(ctx, root, nil, []*ua.Variant{ua.MustVariant(n)})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, ua.StatusOK, add("over"))
	_, ok = h.SecurityGroupNodeID("over")
	require.True(t, ok)
}

// TestSKSSecurityGroupFolderLimit: the server of a KeyService keeps 256
// SecurityGroupFolders by default. AddSecurityGroupFolder of one more is
// Bad_ResourceUnavailable and makes no node, also when called concurrently;
// RemoveSecurityGroupFolder frees a place.
func TestSKSSecurityGroupFolderLimit(t *testing.T) {
	h, _ := newPushModel(t)
	log := &limitLogBuffer{}
	h.srv.cfg.logger = callback.NewLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(log, nil)}))
	ctx := pushCaller(ua.MessageSecurityModeSignAndEncrypt)
	root := ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroups)
	add := func(name string) ua.StatusCode {
		_, st := h.addSecurityGroupFolder(ctx, root, nil, []*ua.Variant{ua.MustVariant(name)})
		return st
	}
	for i := range 250 {
		require.Equal(t, ua.StatusOK, add(fmt.Sprintf("f%d", i)))
	}
	var wg sync.WaitGroup
	var added, refused atomic.Int32
	for i := range 16 {
		wg.Go(func() {
			switch st := add(fmt.Sprintf("c%d", i)); st {
			case ua.StatusOK:
				added.Add(1)
			case ua.StatusBadResourceUnavailable:
				refused.Add(1)
			default:
				t.Error(st)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(6), added.Load())
	require.Equal(t, int32(10), refused.Load())
	require.Equal(t, ua.StatusBadResourceUnavailable, add("over"))
	_, ok := h.SecurityGroupFolderNodeID("over")
	require.False(t, ok)
	require.Equal(t, 1, strings.Count(log.String(), "SKS configuration refused at the limits of the KeyService"), log.String())

	n, ok := h.SecurityGroupFolderNodeID("f0")
	require.True(t, ok)
	_, st := h.removeSecurityGroupFolder(ctx, root, nil, []*ua.Variant{ua.MustVariant(n)})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, ua.StatusOK, add("over"))
	require.Equal(t, ua.StatusBadResourceUnavailable, add("over2"))
}

// TestSKSPushTargetLimit: a KeyPusher keeps 256 push targets and 256 push
// target folders by default. The Methods AddPushTarget and
// AddPushTargetFolder above them are Bad_ResourceUnavailable and make no
// node; RemovePushTarget frees a place.
func TestSKSPushTargetLimit(t *testing.T) {
	h, _ := newPushModel(t)
	ctx := pushCaller(ua.MessageSecurityModeSignAndEncrypt)
	root := ua.NewNumericNodeID(0, id.PublishSubscribeKeyPushTargets)
	policy := ua.MustVariant(ua.NewExtensionObject(&ua.UserTokenPolicy{}))
	addTarget := func(uri string) ua.StatusCode {
		_, st := h.addPushTarget(ctx, root, nil, []*ua.Variant{ua.MustVariant(uri), ua.MustVariant("opc.tcp://host:4840"),
			ua.MustVariant(ua.SecurityPolicyURIBasic256Sha256), policy, ua.MustVariant(uint16(3)), ua.MustVariant(float64(60000))})
		return st
	}
	for i := range 256 {
		require.Equal(t, ua.StatusOK, addTarget(fmt.Sprintf("urn:t%d", i)))
	}
	require.Equal(t, ua.StatusBadResourceUnavailable, addTarget("urn:over"))
	h.mu.Lock()
	_, ok := h.push.targets["urn:over"]
	h.mu.Unlock()
	require.False(t, ok)
	h.mu.Lock()
	n := h.push.targets["urn:t0"].node.ID()
	h.mu.Unlock()
	_, st := h.removePushTarget(ctx, root, nil, []*ua.Variant{ua.MustVariant(n)})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, ua.StatusOK, addTarget("urn:over"))

	for i := range 256 {
		_, st := h.addPushTargetFolder(ctx, root, nil, []*ua.Variant{ua.MustVariant(fmt.Sprintf("f%d", i))})
		require.Equal(t, ua.StatusOK, st)
	}
	_, st = h.addPushTargetFolder(ctx, root, nil, []*ua.Variant{ua.MustVariant("over")})
	require.Equal(t, ua.StatusBadResourceUnavailable, st)
}
