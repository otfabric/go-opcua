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
	const groupUsed = `pubsub: connection "B": writer group "g2": WriterGroupId 1 is used by writer group "g" of connection "A": it is unique for the `
	const writerUsed = `pubsub: connection "B": writer group "g2": writer "b": DataSetWriterId 1 is used by writer "a" of writer group "g" of connection "A": it is unique for the `
	const def, def77, five = "default PublisherId", "default PublisherId UInt64 77", "PublisherId UInt16 5"
	for name, tc := range map[string]struct {
		a, b *ua.PubSubConnectionDataType
		want string
		// pub is the PublisherId of the error of Validate, "" if only the
		// runtime tells that it is one, and added that of the runtime.
		pub, added string
	}{
		"groups":                   {a: mem("A", uint16(5), idGroup("g", 1)), b: mem("B", uint16(5), idGroup("g2", 1)), want: groupUsed, pub: five, added: five},
		"writers":                  {a: mem("A", uint16(5), idGroup("g", 1, 1)), b: mem("B", uint16(5), idGroup("g2", 2, 3, 1)), want: writerUsed, pub: five, added: five},
		"groups, default":          {a: mem("A", nil, idGroup("g", 1)), b: mem("B", nil, idGroup("g2", 1)), want: groupUsed, pub: def, added: def77},
		"writers, default":         {a: mem("A", nil, idGroup("g", 1, 1)), b: mem("B", nil, idGroup("g2", 2, 3, 1)), want: writerUsed, pub: def, added: def77},
		"groups, set and default":  {a: mem("A", uint64(77), idGroup("g", 1)), b: mem("B", nil, idGroup("g2", 1)), want: groupUsed, added: def77},
		"writers, set and default": {a: mem("A", uint64(77), idGroup("g", 1, 1)), b: mem("B", nil, idGroup("g2", 2, 3, 1)), want: writerUsed, added: def77},
		"transports":               {a: mem("A", uint16(5), idGroup("g", 1)), b: mqtt("B", uint16(5), MappingUADP, idGroup("g2", 1)), want: groupUsed, pub: five, added: five},
		"mappings":                 {a: mem("A", "p", idGroup("g", 1)), b: mqtt("B", "p", MappingJSON, jsonGroup("g2", 1, 1)), want: groupUsed, pub: "PublisherId String \"p\"", added: "PublisherId String \"p\""},
		"default of two brokers":   {a: mqtt("A", nil, MappingJSON, jsonGroup("g", 1, 1)), b: mqtt("B", nil, MappingJSON, jsonGroup("g2", 1, 2)), want: groupUsed, pub: def, added: "default PublisherId String \"77\""},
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
		if tc.pub == "" {
			require.NoError(t, verr, name)
			require.EqualError(t, nerr, tc.want+tc.added, name)
		} else {
			require.EqualError(t, verr, tc.want+tc.pub, name)
			require.EqualError(t, nerr, tc.want+tc.pub, name)
		}
		require.EqualError(t, aerr, tc.want+tc.added, name)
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
		require.EqualError(t, err, `pubsub: connection "A": writer group "g2": writer "a": DataSetWriterId 1 is used by writer "a" of writer group "g" of connection "A": it is unique for the PublisherId UInt16 5`)
	}
	require.EqualError(t, Validate(NewConfiguration(nil, mem("A", uint16(5), idGroup("g", 1), idGroup("g2", 1)))),
		`pubsub: connection "A": writer group "g2": WriterGroupId 1 is used by writer group "g" of connection "A": it is unique for the PublisherId UInt16 5`)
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
	_, err = p.AddWriterGroup(conn("C"), idGroup("g2", 2, 2, 2))
	require.EqualError(t, err, `pubsub: connection "C": writer group "g2": writer "b": DataSetWriterId 2 is used by writer "a" of the same writer group: it is unique for the PublisherId UInt64 77`)
	_, err = p.AddWriterGroup(conn("C"), idGroup("g2", 2, 1))
	require.EqualError(t, err, `pubsub: connection "C": writer group "g2": writer "a": DataSetWriterId 1 is used by writer "a" of writer group "g" of connection "D": it is unique for the default PublisherId UInt64 77`)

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

// The six rows of the PublisherId and the ids of its groups and writers: not assigned
// with WriterGroups is the default one, not assigned without them is none, and "A zero
// UInteger and a Null or empty String are invalid PublisherIds" (Part 14 §6.2.7.1);
// duplicates are refused for a PublisherId and taken for distinct ones.
func TestPublisherIDDecisions(t *testing.T) {
	t.Parallel()
	conn := func(name string, pub any, gs ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(memConnection(name, "mem://decide-"+name, pub), gs...)
	}
	sub := AttachReaderGroups(conn("A", nil), ReaderGroup("rg", DataSetReader("r", uint16(1), 1, 1, nil)))
	invalid := func(id string) string {
		return `pubsub: connection "A": PublisherId ` + id + ` is invalid, a zero UInteger or an empty String: configure another one, or none for the default PublisherId`
	}
	for name, tc := range map[string]struct {
		conns []*ua.PubSubConnectionDataType
		pub   any
		want  string
	}{
		"publisher, not assigned":  {conns: []*ua.PubSubConnectionDataType{conn("A", nil, idGroup("g", 1, 1))}, pub: uint64(77)},
		"subscriber, not assigned": {conns: []*ua.PubSubConnectionDataType{sub}},
		"zero Byte":                {conns: []*ua.PubSubConnectionDataType{conn("A", byte(0))}, want: invalid("Byte 0")},
		"zero UInt16":              {conns: []*ua.PubSubConnectionDataType{conn("A", uint16(0), idGroup("g", 1))}, want: invalid("UInt16 0")},
		"zero UInt32":              {conns: []*ua.PubSubConnectionDataType{conn("A", uint32(0))}, want: invalid("UInt32 0")},
		"zero UInt64":              {conns: []*ua.PubSubConnectionDataType{conn("A", uint64(0))}, want: invalid("UInt64 0")},
		"empty String":             {conns: []*ua.PubSubConnectionDataType{conn("A", "")}, want: invalid(`String ""`)},
		"duplicates": {conns: []*ua.PubSubConnectionDataType{conn("A", uint16(5), idGroup("g", 1, 1)), conn("B", uint16(5), idGroup("g", 1, 1))}, pub: uint16(5),
			want: `pubsub: connection "B": writer group "g": WriterGroupId 1 is used by writer group "g" of connection "A": it is unique for the PublisherId UInt16 5`},
		"distinct PublisherIds": {conns: []*ua.PubSubConnectionDataType{conn("A", uint16(5), idGroup("g", 1, 1)), conn("B", uint16(6), idGroup("g", 1, 1))}, pub: uint16(5)},
	} {
		cfg := NewConfiguration(nil, tc.conns...)
		given, err := clone(cfg)
		require.NoError(t, err)
		before, err := ua.Encode(cfg)
		require.NoError(t, err)
		empty, err := New(nil, WithDefaultPublisherID(77))
		require.NoError(t, err)
		add := func() (err error) {
			for _, c := range tc.conns {
				if _, err = empty.AddConnection(c); err != nil {
					break
				}
			}
			return err
		}
		p, nerr := New(cfg, WithDefaultPublisherID(77))
		for _, err := range []error{Validate(cfg), nerr, add()} {
			if tc.want != "" {
				require.EqualError(t, err, tc.want, name)
				require.ErrorIs(t, err, ua.StatusBadConfigurationError, name)
				continue
			}
			require.NoError(t, err, name)
		}
		// No id is replaced, in what was given or in the runtime.
		after, err := ua.Encode(cfg)
		require.NoError(t, err)
		require.Equal(t, before, after, name)
		if tc.want != "" {
			continue
		}
		for _, p := range []*PubSub{p, empty} {
			got := p.Configuration()
			require.Equal(t, tc.pub, variantValue(got.Connections[0].PublisherID), name)
			for i, c := range given.Connections {
				for j, g := range c.WriterGroups {
					require.Equal(t, g.WriterGroupID, got.Connections[i].WriterGroups[j].WriterGroupID, name)
					require.Equal(t, g.DataSetWriters[0].DataSetWriterID, got.Connections[i].WriterGroups[j].DataSetWriters[0].DataSetWriterID, name)
				}
			}
		}
	}
}
