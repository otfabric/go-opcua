// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestNextPubSubVersion: greater than the last one, whatever the clock.
func TestNextPubSubVersion(t *testing.T) {
	now := versionTime(time.Now())
	require.InDelta(t, now, nextPubSubVersion(7), 60)
	require.Equal(t, uint32(math.MaxUint32/2+1), nextPubSubVersion(math.MaxUint32/2))
	require.Equal(t, uint32(math.MaxUint32), nextPubSubVersion(math.MaxUint32-1))
}

// TestPubSubState: the property of a stored configuration.
func TestPubSubState(t *testing.T) {
	want := pubsubStored{digest: [32]byte{1, 2, 3}, mark: 7}
	other := &ua.KeyValuePair{Key: &ua.QualifiedName{NamespaceIndex: 1, Name: pubsubStateKey.Name}, Value: ua.MustVariant(true)}
	got, err := decodePubSubState([]*ua.KeyValuePair{nil, {}, other, want.encode()})
	require.NoError(t, err)
	require.Equal(t, want, got)
	got, err = decodePubSubState([]*ua.KeyValuePair{other})
	require.NoError(t, err)
	require.Zero(t, got)
	b := want.encode().Value.Value().([]byte)
	for _, v := range []*ua.Variant{nil, ua.MustVariant("x"), ua.MustVariant(b[:len(b)-1]), ua.MustVariant(append([]byte{2}, b[1:]...))} {
		_, err := decodePubSubState([]*ua.KeyValuePair{{Key: &pubsubStateKey, Value: v}})
		require.Error(t, err)
	}
	// It is no property of the configuration.
	top := &pubsubTop{}
	require.Same(t, top, top.merge(&ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{want.encode()}}))
}

// TestPubSubDigest: the order of the components does not matter, the rest does.
func TestPubSubDigest(t *testing.T) {
	config := func(flip bool, name string, v uint32) *ua.PubSubConfigurationDataType {
		two := []string{"a", "b"}
		if flip {
			two = []string{"b", "a"}
		}
		cfg := &ua.PubSubConfigurationDataType{Enabled: true}
		for _, x := range two {
			cfg.PublishedDataSets = append(cfg.PublishedDataSets, &ua.PublishedDataSetDataType{Name: x})
			c := &ua.PubSubConnectionDataType{Name: x}
			for _, y := range two {
				w := &ua.WriterGroupDataType{Name: y, MessageSettings: ua.NewExtensionObject(&ua.UADPWriterGroupMessageDataType{GroupVersion: v})}
				r := &ua.ReaderGroupDataType{Name: y}
				for _, z := range two {
					w.DataSetWriters = append(w.DataSetWriters, &ua.DataSetWriterDataType{Name: z + name})
					r.DataSetReaders = append(r.DataSetReaders, &ua.DataSetReaderDataType{Name: z})
				}
				c.WriterGroups, c.ReaderGroups = append(c.WriterGroups, w), append(c.ReaderGroups, r)
			}
			cfg.Connections = append(cfg.Connections, c)
		}
		return cfg
	}
	a := config(false, "", 1)
	want := pubsubDigest(a, &pubsubTop{}, sksContent{})
	require.Equal(t, config(false, "", 1), a, "it is not changed")
	require.Equal(t, want, pubsubDigest(config(true, "", 1), &pubsubTop{}, sksContent{}))
	require.NotEqual(t, want, pubsubDigest(config(false, "x", 1), &pubsubTop{}, sksContent{}))
	require.NotEqual(t, want, pubsubDigest(config(false, "", 2), &pubsubTop{}, sksContent{}))
	require.NotEqual(t, want, pubsubDigest(a, &pubsubTop{props: []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant(true)}}}, sksContent{}))
	a.Enabled = false
	require.NotEqual(t, want, pubsubDigest(a, &pubsubTop{}, sksContent{}))
}

// FuzzPubSubState: the property of a store that was changed.
func FuzzPubSubState(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(pubsubStored{mark: 7}.encode().Value.Value().([]byte))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := decodePubSubState([]*ua.KeyValuePair{{Key: &pubsubStateKey, Value: ua.MustVariant(b)}})
		if err == nil {
			require.Equal(t, b, p.encode().Value.Value())
		}
	})
}

func TestVersionTime(t *testing.T) {
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, uint32(1), versionTime(epoch))
	require.Equal(t, uint32(1), versionTime(epoch.Add(-time.Hour)))
	require.Equal(t, uint32(60), versionTime(epoch.Add(time.Minute)))
	require.Equal(t, uint32(math.MaxUint32), versionTime(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)))
}
