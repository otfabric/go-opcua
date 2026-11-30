// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// idGroup is a WriterGroup with a DataSetWriter for each of writers.
func idGroup(name string, id uint16, writers ...uint16) *ua.WriterGroupDataType {
	g := WriterGroup(name, id, time.Second)
	for i, w := range writers {
		g.DataSetWriters = append(g.DataSetWriters, DataSetWriter(string(rune('a'+i)), w, ""))
	}
	return g
}

func jsonGroup(name string, id, writer uint16) *ua.WriterGroupDataType {
	return JSONWriterGroup(name, id, time.Second, "q/"+name, DataSetWriter("a", writer, ""))
}

// A WriterGroupId "shall be unique across all WriterGroups for a PublisherId" and a
// DataSetWriterId "across all DataSetWriters for a PublisherId" (Part 14 §6.2.6.1,
// §6.2.4.1), whatever the connection.
func TestIDsUniqueForPublisher(t *testing.T) {
	t.Parallel()
	mem := func(name string, pub any, gs ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(memConnection(name, "mem://ids-"+name, pub), gs...)
	}
	mqtt := func(name string, pub any, m MessageMapping, gs ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(MQTTConnection(name, "mqtt://localhost:1", pub, m), gs...)
	}
	queued := func(g *ua.WriterGroupDataType) *ua.WriterGroupDataType {
		for _, w := range g.DataSetWriters {
			SetWriterQueue(w, "q", "")
		}
		return g
	}
	const groupUsed = `pubsub: connection "B": writer group "g2": WriterGroupId 1 is used by writer group "g" of connection "A": it is unique for a PublisherId`
	const writerUsed = `pubsub: connection "B": writer group "g2": writer "b": DataSetWriterId 1 is used by writer "a" of writer group "g" of connection "A": it is unique for a PublisherId`
	for name, tc := range map[string]struct {
		a, b *ua.PubSubConnectionDataType
		want string
		// late: only the runtime knows the default PublisherId.
		late bool
	}{
		"groups":                   {a: mem("A", uint16(5), idGroup("g", 1)), b: mem("B", uint16(5), idGroup("g2", 1)), want: groupUsed},
		"writers":                  {a: mem("A", uint16(5), idGroup("g", 1, 1)), b: mem("B", uint16(5), idGroup("g2", 2, 3, 1)), want: writerUsed},
		"groups, default":          {a: mem("A", nil, idGroup("g", 1)), b: mem("B", nil, idGroup("g2", 1)), want: groupUsed},
		"writers, default":         {a: mem("A", nil, idGroup("g", 1, 1)), b: mem("B", nil, idGroup("g2", 2, 3, 1)), want: writerUsed},
		"groups, set and default":  {a: mem("A", uint64(77), idGroup("g", 1)), b: mem("B", nil, idGroup("g2", 1)), want: groupUsed, late: true},
		"writers, set and default": {a: mem("A", uint64(77), idGroup("g", 1, 1)), b: mem("B", nil, idGroup("g2", 2, 3, 1)), want: writerUsed, late: true},
		"transports":               {a: mem("A", uint16(5), idGroup("g", 1)), b: mqtt("B", uint16(5), MappingUADP, idGroup("g2", 1)), want: groupUsed},
		"mappings":                 {a: mem("A", "p", idGroup("g", 1)), b: mqtt("B", "p", MappingJSON, jsonGroup("g2", 1, 1)), want: groupUsed},
		"default of two brokers":   {a: mqtt("A", nil, MappingJSON, jsonGroup("g", 1, 1)), b: mqtt("B", nil, MappingJSON, jsonGroup("g2", 1, 2)), want: groupUsed},
		"another PublisherId":      {a: mem("A", uint16(5), idGroup("g", 1, 1)), b: mem("B", uint16(6), idGroup("g2", 1, 1))},
		"another DataType":         {a: mem("A", uint16(5), idGroup("g", 1, 1)), b: mem("B", uint32(5), idGroup("g2", 1, 1))},
		"set and default":          {a: mem("A", uint16(5), idGroup("g", 1, 1)), b: mem("B", nil, idGroup("g2", 1, 1))},
		"default of both mappings": {a: mqtt("A", nil, MappingUADP, queued(idGroup("g", 1, 1))), b: mqtt("B", nil, MappingJSON, jsonGroup("g2", 1, 1))},
		"subscriber":               {a: mem("A", nil, idGroup("g", 1, 1)), b: AttachReaderGroups(mem("B", nil), ReaderGroup("rg"))},
	} {
		cfg := NewConfiguration(nil, tc.a, tc.b)
		verr := Validate(cfg)
		_, nerr := New(cfg, WithDefaultPublisherID(77))
		p, err := New(NewConfiguration(nil, tc.a), WithDefaultPublisherID(77))
		require.NoError(t, err, name)
		before := p.Configuration()
		_, aerr := p.AddConnection(tc.b)
		if tc.want == "" {
			require.NoError(t, verr, name)
			require.NoError(t, nerr, name)
			require.NoError(t, aerr, name)
			continue
		}
		if tc.late {
			require.NoError(t, verr, name)
		} else {
			require.EqualError(t, verr, tc.want, name)
		}
		require.EqualError(t, nerr, tc.want, name)
		require.EqualError(t, aerr, tc.want, name)
		require.ErrorIs(t, aerr, ua.StatusBadConfigurationError, name)
		require.Equal(t, before, p.Configuration(), name)

		// The other connection does not matter once it is gone.
		id, _ := p.Lookup(KindConnection, Root, "A")
		require.NoError(t, p.RemoveConnection(id), name)
		_, err = p.AddConnection(tc.b)
		require.NoError(t, err, name)
	}

	// Of one connection.
	twice := mem("A", uint16(5), idGroup("g", 1, 1), idGroup("g2", 2, 1))
	for _, err := range []error{Validate(NewConfiguration(nil, twice)), func() error {
		p, err := New(nil)
		require.NoError(t, err)
		_, err = p.AddConnection(twice)
		require.Empty(t, p.Configuration().Connections)
		return err
	}()} {
		require.EqualError(t, err, `pubsub: connection "A": writer group "g2": writer "a": DataSetWriterId 1 is used by writer "a" of writer group "g" of connection "A": it is unique for a PublisherId`)
	}
	require.EqualError(t, Validate(NewConfiguration(nil, mem("A", uint16(5), idGroup("g", 1), idGroup("g2", 1)))),
		`pubsub: connection "A": writer group "g2": WriterGroupId 1 is used by writer group "g" of connection "A": it is unique for a PublisherId`)
}

// The same for a WriterGroup and a DataSetWriter that are added, which are not there
// if they are refused, not even for a moment.
func TestAddedIDsUniqueForPublisher(t *testing.T) {
	t.Parallel()
	var events []Event
	p, err := New(NewConfiguration(nil,
		AttachWriterGroups(memConnection("A", "mem://added-a", uint16(5)), idGroup("g", 1, 1)),
		memConnection("B", "mem://added-b", uint16(5)), memConnection("C", "mem://added-c", nil),
		AttachWriterGroups(memConnection("D", "mem://added-d", uint64(77)), idGroup("g", 1, 1))),
		WithDefaultPublisherID(77), WithEventHandler(func(e Event) { events = append(events, e) }))
	require.NoError(t, err)
	conn := func(name string) ComponentID {
		id, ok := p.Lookup(KindConnection, Root, name)
		require.True(t, ok)
		return id
	}
	before := p.Configuration()
	events = nil
	for _, name := range []string{"B", "C"} {
		for _, g := range []*ua.WriterGroupDataType{idGroup("g2", 1), idGroup("g2", 2, 2, 1), idGroup("g2", 2, 2, 2)} {
			_, err := p.AddWriterGroup(conn(name), g)
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		}
	}
	require.Empty(t, events)
	require.Equal(t, before, p.Configuration())

	g, err := p.AddWriterGroup(conn("B"), idGroup("g2", 2, 2))
	require.NoError(t, err)
	for _, w := range []uint16{1, 2} {
		_, err := p.AddDataSetWriter(g, DataSetWriter("x", w, ""))
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	}
	w, err := p.AddDataSetWriter(g, DataSetWriter("x", 3, ""))
	require.NoError(t, err)
	require.NoError(t, p.RemoveDataSetWriter(w))
	_, err = p.AddDataSetWriter(g, DataSetWriter("y", 3, ""))
	require.NoError(t, err)
	_, err = p.AddWriterGroup(conn("C"), idGroup("g3", 2, 2))
	require.NoError(t, err)
	pub, err := p.PublisherID(conn("C"))
	require.NoError(t, err)
	require.Equal(t, p.DefaultPublisherID(transport.ProfileUDPUADP), pub)
}
