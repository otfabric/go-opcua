// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// version is the GroupVersion of the WriterGroup of pubsubConfig.
func (f *fx) version(t *testing.T) uint32 {
	t.Helper()
	v, err := f.srv.PubSub().GroupVersion(f.lookupGroup(t, pubConn, wgName))
	require.NoError(t, err)
	return v
}

// writers are the DataSetWriters of the WriterGroup of pubsubConfig.
func (f *fx) writers(t *testing.T) (out []string) {
	t.Helper()
	g, err := f.srv.PubSub().WriterGroupConfig(f.lookupGroup(t, pubConn, wgName))
	require.NoError(t, err)
	for _, w := range g.DataSetWriters {
		out = append(out, w.Name)
	}
	return out
}

// secondWriter establishes the persistent endpoint name with a DataSetWriter of
// its own in the WriterGroup of pubsubConfig.
func (f *fx) secondWriter(t *testing.T, name string) *ua.NodeID {
	t.Helper()
	r := f.publisherRequest(name, 10, 12)
	cfg := r.CommunicationConfigurations[0].PubSubConfiguration
	cfg.Connections[0].Name, cfg.Connections[0].WriterGroups[0].Name = pubConn, wgName
	r.CommunicationConfigurations[0].ConfigurationReferences = []*ua.PubSubConfigurationRefDataType{ref(refAdd|refPDS, 0, 0, 0), ref(refAdd|refWriter, 0, 0, 0)}
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	return res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
}

// foreignWriter adds a DataSetWriter that is no endpoint's to the WriterGroup
// of pubsubConfig, as a client.
func (f *fx) foreignWriter(t *testing.T, id uint16) ua.StatusCode {
	t.Helper()
	cfg := f.pubsubConfig(0)
	w := cfg.Connections[0].WriterGroups[0].DataSetWriters[0]
	w.Name, w.DataSetWriterID = "foreign", id
	return f.update(t, cfg, ref(refAdd|refWriter, 0, 0, 0))
}

// TestGroupVersionRestart: the GroupVersion of the WriterGroup of persistent
// endpoints is the same after a restart that restores its layout, and greater
// with another one (Part 14 §6.3.1.1.2, Part 81 §6.6.2).
func TestGroupVersionRestart(t *testing.T) {
	t.Parallel()
	const late = "urn:go-opcua:uafx:test:late"
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	f.persistent(t, "P")
	v1 := f.version(t)
	require.NotZero(t, v1)
	f = f.restart(t, opts)
	require.Equal(t, v1, f.version(t))

	ep2 := f.secondWriter(t, "S")
	v2 := f.version(t)
	require.Greater(t, v2, v1)
	f = f.restart(t, opts)
	require.Empty(t, f.conns.Quarantined())
	require.Equal(t, v2, f.version(t))
	require.Equal(t, []string{writerName, "SW"}, f.writers(t))

	// Without the second endpoint: another layout.
	f.stop(t)
	require.Equal(t, 1, rewrite(t, mem, "ep/", func(v []byte) ([]byte, bool) {
		if _, ok, err := fxserver.NotOwner(v, "S"); err != nil || !ok {
			return v, false
		}
		out, err := fxserver.WithLateNode(v, late, "late-1")
		require.NoError(t, err)
		return out, true
	}))
	f = newFX(t, opts)
	require.Len(t, f.conns.Quarantined(), 1)
	require.Equal(t, []string{writerName}, f.writers(t))
	require.Greater(t, f.version(t), v2)
	require.NotNil(t, ep2)
}

// TestGroupVersionClose: an endpoint that is removed takes its DataSetWriter
// from the WriterGroup of another, also in a removal the restart completes.
func TestGroupVersionClose(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	ep := f.persistent(t, "P")
	ep2 := f.secondWriter(t, "S")
	v2 := f.version(t)
	sc, res := f.close(t, true, ep2)
	require.Equal(t, ua.StatusOK, sc, "%v", res)
	v3 := f.version(t)
	require.Greater(t, v3, v2)
	f = f.restart(t, opts)
	require.Equal(t, v3, f.version(t))
	require.Equal(t, []string{writerName}, f.writers(t))
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)

	f.secondWriter(t, "T")
	v4 := f.version(t)
	f.stop(t)
	require.Equal(t, 1, rewrite(t, mem, "ep/", func(v []byte) ([]byte, bool) {
		if _, ok, err := fxserver.NotOwner(v, "T"); err != nil || !ok {
			return v, false
		}
		out, err := fxserver.RemovePending(v)
		require.NoError(t, err)
		return out, true
	}))
	f = newFX(t, opts)
	require.Equal(t, []string{writerName}, f.writers(t))
	require.Greater(t, f.version(t), v4)
}

// TestGroupVersionForeignWriter: a DataSetWriter that no record restores is not
// in the layout of a restart, which has a GroupVersion of its own; without one
// the change is refused.
func TestGroupVersionForeignWriter(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
	f := newFX(t, opts)
	f.persistent(t, "P")
	require.Equal(t, ua.StatusOK, f.foreignWriter(t, 13))
	v := f.version(t)
	f = f.restart(t, opts)
	require.Equal(t, []string{writerName}, f.writers(t))
	require.Equal(t, v+1, f.version(t))

	require.Equal(t, ua.StatusOK, f.foreignWriter(t, 14))
	v = f.version(t)
	cfg := f.pubsubConfig(0)
	cfg.Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion = math.MaxUint32
	require.Equal(t, ua.StatusBadConfigurationError, f.update(t, cfg, ref(ua.PubSubConfigurationRefMaskElementModify|refWG, 0, 0, 0)))
	require.Equal(t, v, f.version(t))
}

// TestGroupVersionUnsettledStore: a change that stands while its record is not
// known to be durable is published when it is.
func TestGroupVersionUnsettledStore(t *testing.T) {
	t.Parallel()
	store := storetest.NewFaulty(&fxstore.MemoryStore{})
	opts := fxserver.ConnectionOptions{Store: store}
	f := newFX(t, opts)
	f.persistent(t, "P")
	v := f.version(t)
	store.FailLoadsWith(storetest.ErrInjected)
	store.FailApply(storetest.FailLost)
	require.Equal(t, ua.StatusOK, f.foreignWriter(t, 13))
	require.True(t, f.conns.Persistence().Store.Fenced)
	require.Equal(t, v, f.version(t), "the last one that was published")
	require.Equal(t, []string{writerName, "foreign"}, f.writers(t))
	store.FailLoadsWith(nil)
	require.Eventually(t, func() bool { return f.version(t) > v }, 20*time.Second, 10*time.Millisecond)
	require.False(t, f.conns.Persistence().Store.Fenced)
	v = f.version(t)
	f = f.restart(t, opts)
	require.Equal(t, v+1, f.version(t))
}
