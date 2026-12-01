// SPDX-License-Identifier: MIT

package fxserver

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

func sampleEndpoint() (*epIdentity, *epBody) {
	id := &epIdentity{
		Namespaces:       []string{"http://opcfoundation.org/UA/", "urn:app", "urn:fx"},
		AC:               ua.NewNumericNodeID(2, 10),
		Endpoint:         ua.NewNumericNodeID(2, 11),
		FunctionalEntity: ua.NewStringNodeID(1, "FE"),
		Name:             "EP",
		Nodes:            []*ua.NodeID{ua.NewNumericNodeID(2, 11), ua.NewNumericNodeID(2, 12)},
		WriterGroupIDs:   []uint16{0x8000},
		DataSetWriterIDs: []uint16{0x8001},
		Components:       []string{componentKey("conn/C")},
		Paths:            []string{"conn/C"},
	}
	body := &epBody{
		State: stateActive, Enabled: true, Folder: ua.NewNumericNodeID(2, 5), Mode: 1,
		Inputs:       []*ua.NodeID{ua.NewStringNodeID(1, "in")},
		CreationTime: time.Unix(1700000000, 0).UTC(), ModificationTime: time.Unix(1700000001, 0).UTC(),
		Reader: componentKey("reader/C/G/R"), OwnReader: true,
	}
	return id, body
}

// TestRecordRoundTrip: records decode to what was encoded; the identity
// header decodes on its own when the body is corrupt; truncation, checksums,
// the format byte and trailing data are detected.
func TestRecordRoundTrip(t *testing.T) {
	t.Parallel()
	id, body := sampleEndpoint()
	b, err := encodeEndpoint(id, body)
	require.NoError(t, err)
	gid, gbody, err := decodeEndpoint(b)
	require.NoError(t, err)
	require.Equal(t, id.Name, gid.Name)
	require.Equal(t, id.Paths, gid.Paths)
	require.True(t, id.Endpoint.Equal(gid.Endpoint))
	require.Equal(t, body.Reader, gbody.Reader)
	require.True(t, body.CreationTime.Equal(gbody.CreationTime))

	// A corrupt body: the identity is still read.
	bad := append([]byte(nil), b...)
	bad[len(bad)-6] ^= 0xff
	gid, gbody, err = decodeEndpoint(bad)
	require.ErrorIs(t, err, errRecord)
	require.NotNil(t, gid)
	require.Nil(t, gbody)
	// Trailing data.
	_, _, err = decodeEndpoint(append(append([]byte(nil), b...), 0))
	require.ErrorIs(t, err, errRecord)
	// Format byte, truncation, a corrupt identity.
	for name, v := range map[string][]byte{
		"empty": nil, "format": append([]byte{9}, b[1:]...), "short": b[:5],
		"length":   append([]byte{recordFormat, 0xff, 0xff, 0xff, 0x7f}, b[5:]...),
		"identity": func() []byte { c := append([]byte(nil), b...); c[6] ^= 0xff; return c }(),
	} {
		gid, _, err := decodeEndpoint(v)
		require.ErrorIs(t, err, errRecord, name)
		require.Nil(t, gid, name)
	}
	// A part that checksums but does not decode exactly.
	junk := appendPart([]byte{recordFormat}, []byte{1, 2, 3})
	_, _, err = decodeEndpoint(junk)
	require.ErrorIs(t, err, errRecord)
	ib, _ := ua.Encode(id)
	_, _, err = decodeEndpoint(appendPart(appendPart([]byte{recordFormat}, ib), []byte{0xff}))
	require.ErrorIs(t, err, errRecord)
	_, _, err = decodeEndpoint(appendPart([]byte{recordFormat}, append(ib, 0)))
	require.ErrorIs(t, err, errRecord, "left-over bytes in a part")

	c := &compRecord{Namespaces: id.Namespaces, Kind: uint8(pubsub.KindConnection), Path: []string{"C"},
		Config:     ua.NewExtensionObject(pubsub.UDPConnection("C", "opc.udp://239.0.0.1:4840", uint16(3))),
		Provenance: provCreated, Refs: []string{"a/b"}}
	cb, err := encodeComponent(c)
	require.NoError(t, err)
	gc, err := decodeComponent(cb)
	require.NoError(t, err)
	require.Equal(t, c.Path, gc.Path)
	require.Equal(t, "C", gc.Config.Value.(*ua.PubSubConnectionDataType).Name)
	for name, v := range map[string][]byte{
		"empty": nil, "format": append([]byte{9}, cb[1:]...), "short": cb[:3],
		"trailing": append(append([]byte(nil), cb...), 0), "junk": junk,
	} {
		_, err := decodeComponent(v)
		require.ErrorIs(t, err, errRecord, name)
	}
	_, err = relatedOf([]byte{0xff})
	require.ErrorIs(t, err, errRecord)
	rb, err := ua.Encode(&uafx.RelatedEndpoint{ConnectionEndpointName: "R"})
	require.NoError(t, err)
	r, err := relatedOf(rb)
	require.NoError(t, err)
	require.Equal(t, "R", r.ConnectionEndpointName)
}

// TestRecordKeys: keys are qualified by namespace URI, not index.
func TestRecordKeys(t *testing.T) {
	t.Parallel()
	a := []string{"http://opcfoundation.org/UA/", "urn:a", "urn:b"}
	b := []string{"http://opcfoundation.org/UA/", "urn:b", "urn:a"}
	require.Equal(t, "urn:a|i=5", qualified(ua.NewNumericNodeID(1, 5), a))
	require.Equal(t, qualified(ua.NewNumericNodeID(1, 5), a), qualified(ua.NewNumericNodeID(2, 5), b))
	require.Equal(t, "http://opcfoundation.org/UA/|i=5", qualified(ua.NewNumericNodeID(0, 5), a))
	require.Empty(t, qualified(nil, a))
	require.Empty(t, qualified(ua.NewNumericNodeID(7, 5), a))
	k := endpointKey(ua.NewNumericNodeID(1, 1), ua.NewNumericNodeID(2, 2), a)
	require.Equal(t, k, endpointKey(ua.NewNumericNodeID(2, 1), ua.NewNumericNodeID(1, 2), b))
	require.Len(t, k, 65)
	require.Equal(t, k[:32], acOfKey(k))
	require.Empty(t, acOfKey("nokey"))
	require.NotEqual(t, hashKey("ab", "c"), hashKey("a", "bc"), "parts are length-prefixed")
	require.Equal(t, "Connection/C/G", componentPath(pubsub.KindConnection, "C", "G"))
	require.NotEqual(t, componentPath(pubsub.KindReaderGroup, "Line/Cell", "1"), componentPath(pubsub.KindReaderGroup, "Line", "Cell/1"))
	require.NotEqual(t, componentPath(pubsub.KindReaderGroup, "Line%2FCell", "1"), componentPath(pubsub.KindReaderGroup, "Line/Cell", "1"))
	path := componentPath(pubsub.KindReaderGroup, "Line/Cell", "100%")
	require.True(t, hasPath([]string{path}, path))
	require.True(t, hasPath([]string{"ReaderGroup/Line/Cell/100%"}, path), "of a record of an earlier version")
	require.False(t, hasPath([]string{"ReaderGroup/Line/Cell"}, path))
}

// TestRemap: every NodeId of a PubSub configuration, nested in
// ExtensionObjects and Variants included, follows a reordered
// NamespaceArray; a missing namespace fails; an ExpandedNodeId with a
// NamespaceUri is left alone.
func TestRemap(t *testing.T) {
	t.Parallel()
	from := []string{"http://opcfoundation.org/UA/", "urn:a", "urn:b"}
	to := []string{"http://opcfoundation.org/UA/", "urn:x", "urn:b", "urn:a"}
	r := newRemapper(from, to)
	require.False(t, r.identity())
	require.True(t, newRemapper(from, from).identity())
	require.False(t, newRemapper(from, from[:2]).identity())

	pds := &ua.PublishedDataSetDataType{
		Name:            "P",
		DataSetMetaData: &ua.DataSetMetaDataType{Namespaces: []string{"urn:a"}, Fields: []*ua.FieldMetaData{{DataType: ua.NewNumericNodeID(1, 8)}}},
		DataSetSource: ua.NewExtensionObject(&ua.PublishedDataItemsDataType{
			PublishedData: []*ua.PublishedVariableDataType{{PublishedVariable: ua.NewNumericNodeID(1, 7), AttributeID: 13,
				SubstituteValue: ua.MustVariant(ua.NewStringNodeID(2, "sub"))}},
		}),
	}
	reader := &ua.DataSetReaderDataType{
		Name: "R",
		SubscribedDataSet: ua.NewExtensionObject(&ua.TargetVariablesDataType{
			TargetVariables: []*ua.FieldTargetDataType{{TargetNodeID: ua.NewStringNodeID(1, "t"), AttributeID: 13}},
		}),
		DataSetReaderProperties: []*ua.KeyValuePair{{Key: &ua.QualifiedName{NamespaceIndex: 1, Name: "k"},
			Value: ua.MustVariant(ua.NewExpandedNodeID(ua.NewNumericNodeID(2, 9), "", 0))}},
	}
	pds.DataSetMetaData.Fields[0].Properties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{NamespaceIndex: 1, Name: "own"}}}
	names := []*ua.KeyValuePair{
		{Key: &ua.QualifiedName{NamespaceIndex: 2, Name: "k"}, Value: ua.MustVariant([]*ua.QualifiedName{{NamespaceIndex: 1}, {Name: "ua"}})},
		{Key: &ua.QualifiedName{NamespaceIndex: 9, Name: "beyond the NamespaceArray"}},
		{},
	}
	keep := ua.NewExpandedNodeID(ua.NewNumericNodeID(1, 3), "urn:other", 0)
	cfg := &ua.PubSubConfiguration2DataType{
		PublishedDataSets: []*ua.PublishedDataSetDataType{pds},
		Connections: []*ua.PubSubConnectionDataType{{Name: "C",
			ReaderGroups:         []*ua.ReaderGroupDataType{{Name: "G", DataSetReaders: []*ua.DataSetReaderDataType{reader}, GroupProperties: names}},
			ConnectionProperties: []*ua.KeyValuePair{{Value: ua.MustVariant(keep)}},
		}},
	}
	require.NoError(t, r.remap(cfg))
	require.Equal(t, uint16(1), pds.DataSetMetaData.Fields[0].DataType.Namespace(), "an index of its own Namespaces")
	pv := pds.DataSetSource.Value.(*ua.PublishedDataItemsDataType).PublishedData[0]
	require.Equal(t, uint16(3), pv.PublishedVariable.Namespace())
	require.Equal(t, uint16(2), pv.SubstituteValue.Value().(*ua.NodeID).Namespace())
	tv := reader.SubscribedDataSet.Value.(*ua.TargetVariablesDataType).TargetVariables[0]
	require.Equal(t, uint16(3), tv.TargetNodeID.Namespace())
	require.Equal(t, uint16(2), reader.DataSetReaderProperties[0].Value.Value().(*ua.ExpandedNodeID).NodeID.Namespace())
	require.Equal(t, uint16(3), reader.DataSetReaderProperties[0].Key.NamespaceIndex)
	require.Equal(t, uint16(2), names[0].Key.NamespaceIndex)
	require.Equal(t, []*ua.QualifiedName{{NamespaceIndex: 3}, {Name: "ua"}}, names[0].Value.Value())
	require.Equal(t, uint16(9), names[1].Key.NamespaceIndex, "an index without namespace stays")
	require.Equal(t, uint16(1), pds.DataSetMetaData.Fields[0].Properties[0].Key.NamespaceIndex, "an index of its own Namespaces")
	require.Equal(t, uint16(1), keep.NodeID.Namespace(), "an ExpandedNodeId with a NamespaceUri is not remapped")

	// A two-byte NodeId cannot hold a namespace: it is replaced.
	id := &epIdentity{AC: ua.NewTwoByteNodeID(5), Nodes: []*ua.NodeID{ua.NewFourByteNodeID(1, 6)}}
	require.NoError(t, newRemapper([]string{"urn:z", "urn:a"}, []string{"urn:q", "urn:z", "urn:a"}).remap(id))
	require.Equal(t, uint16(1), id.AC.Namespace())
	require.Equal(t, uint32(5), id.AC.IntID())
	require.Equal(t, uint16(2), id.Nodes[0].Namespace())

	// Missing namespaces.
	require.ErrorIs(t, newRemapper(from, from[:2]).remap(&epIdentity{AC: ua.NewNumericNodeID(2, 1)}), errNamespace)
	require.ErrorIs(t, r.remap(&epIdentity{AC: ua.NewNumericNodeID(9, 1)}), errNamespace)
	q := &ua.QualifiedName{NamespaceIndex: 2, Name: "q"}
	require.ErrorIs(t, newRemapper(from, from[:2]).remap(q), errNamespace)
	require.Equal(t, []string{from[2]}, usedMissing(from, from[:2], q, &ua.QualifiedName{NamespaceIndex: 9}))
	// Maps and interfaces are walked; a cycle stops.
	m := map[string]any{"x": ua.NewNumericNodeID(1, 1)}
	require.NoError(t, r.remap(m))
	require.Equal(t, uint16(3), m["x"].(*ua.NodeID).Namespace())
	type loop struct{ Next *loop }
	l := &loop{}
	l.Next = l
	require.NoError(t, r.remap(l))
	// Nesting deeper than the walker goes.
	var deep any = ua.NewNumericNodeID(1, 1)
	for range 70 {
		deep = []any{deep}
	}
	require.ErrorIs(t, r.remap(deep), errRecord)
}

func TestWithNamespace(t *testing.T) {
	t.Parallel()
	for _, n := range []*ua.NodeID{
		ua.NewTwoByteNodeID(1), ua.NewFourByteNodeID(1, 300), ua.NewNumericNodeID(1, 1<<20),
		ua.NewStringNodeID(1, "s"), ua.NewGUIDNodeID(1, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"),
		ua.NewByteStringNodeID(1, []byte{1, 2}),
	} {
		m := withNamespace(n, 400)
		require.NotNil(t, m, n.String())
		require.Equal(t, uint16(400), m.Namespace())
		require.Equal(t, n.Type() == ua.NodeIDTypeString, m.Type() == ua.NodeIDTypeString)
		// The identifier is the same, whatever its type.
		require.Equal(t, n.IntID(), m.IntID(), n.String())
		require.Equal(t, n.StringID(), m.StringID(), n.String())
		m2 := withNamespace(m, n.Namespace())
		require.Equal(t, n.String(), m2.String(), "back in its namespace it is the same NodeId")
	}
}

// FuzzDecodeEndpoint: an endpoint record from the store is untrusted: it
// decodes or fails with errRecord, never panics, and what decodes encodes
// again. The fuzzer mutates the identity header and the body, which the
// harness frames with their lengths and CRC-32C, so the mutations reach
// the decoders rather than the checksum; the concatenation of the two is
// tried as a whole record too, for the framing.
func FuzzDecodeEndpoint(f *testing.F) {
	id, body := sampleEndpoint()
	ib, err := ua.Encode(id)
	if err != nil {
		f.Fatal(err)
	}
	bb, err := ua.Encode(body)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ib, bb)
	f.Add(ib[:len(ib)/2], bb)
	f.Add(ib, bb[:len(bb)/2])
	f.Add([]byte{recordFormat}, []byte{})
	f.Fuzz(func(t *testing.T, ib, bb []byte) {
		check := func(v []byte) {
			gid, gbody, err := decodeEndpoint(v)
			if err != nil {
				require.ErrorIs(t, err, errRecord)
				return
			}
			_, err = encodeEndpoint(gid, gbody)
			require.NoError(t, err)
			_ = newRemapper(gid.Namespaces, id.Namespaces).remap(gid)
			_ = newRemapper(gid.Namespaces, id.Namespaces).remap(gbody)
		}
		check(appendPart(appendPart([]byte{recordFormat}, ib), bb))
		check(append(append([]byte{}, ib...), bb...))
	})
}

// FuzzDecodeComponent: a component record is untrusted as well; the
// harness frames the mutated part with its length and CRC-32C.
func FuzzDecodeComponent(f *testing.F) {
	c := &compRecord{Namespaces: []string{"http://opcfoundation.org/UA/"}, Kind: uint8(pubsub.KindWriterGroup), Path: []string{"C", "G"},
		Config: ua.NewExtensionObject(pubsub.WriterGroup("G", 0x8000, time.Second)), Provenance: provAdopted}
	b, err := ua.Encode(c)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add(b[:len(b)-1])
	f.Fuzz(func(t *testing.T, part []byte) {
		for _, v := range [][]byte{appendPart([]byte{recordFormat}, part), part} {
			r, err := decodeComponent(v)
			if err != nil {
				require.ErrorIs(t, err, errRecord)
				continue
			}
			_, err = encodeComponent(r)
			require.NoError(t, err)
			_ = newRemapper(r.Namespaces, c.Namespaces).remap(r)
		}
	})
}

// FuzzDecodeStored: the record of a stored configuration Variable is
// untrusted as well: it decodes or fails with errRecord, never panics, and
// what decodes encodes again and remaps; the harness frames the mutated
// part with its length and CRC-32C.
func FuzzDecodeStored(f *testing.F) {
	r := &storedRecord{Namespaces: []string{"http://opcfoundation.org/UA/", "urn:app"}, Variable: ua.NewNumericNodeID(1, 7),
		Value: ua.MustVariant([]float64{1, 2})}
	b, err := ua.Encode(r)
	if err != nil {
		f.Fatal(err)
	}
	n, err := ua.Encode(&storedRecord{Namespaces: r.Namespaces, Variable: ua.NewStringNodeID(1, "v"), Value: ua.MustVariant(ua.NewNumericNodeID(1, 3))})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add(n)
	f.Add(b[:len(b)-1])
	f.Fuzz(func(t *testing.T, part []byte) {
		for _, v := range [][]byte{appendPart([]byte{recordFormat}, part), part} {
			got, err := decodeStored(v)
			if err != nil {
				require.ErrorIs(t, err, errRecord)
				continue
			}
			_, err = encodeStored(got)
			require.NoError(t, err)
			_ = newRemapper(got.Namespaces, r.Namespaces).remap(got)
		}
	})
}

// TestDecodeStored: the framing and the Variable of a stored record are
// checked.
func TestDecodeStored(t *testing.T) {
	v, err := encodeStored(&storedRecord{Variable: ua.NewNumericNodeID(1, 7), Value: ua.MustVariant(1.5)})
	require.NoError(t, err)
	got, err := decodeStored(v)
	require.NoError(t, err)
	require.Equal(t, 1.5, got.Value.Value())
	for name, b := range map[string][]byte{
		"empty":    nil,
		"format":   append([]byte{9}, v[1:]...),
		"trailing": append(append([]byte{}, v...), 0),
		"checksum": append(append([]byte{}, v[:len(v)-1]...), v[len(v)-1]^1),
	} {
		_, err := decodeStored(b)
		require.ErrorIs(t, err, errRecord, name)
	}
	nv, err := ua.Encode(&storedRecord{Value: ua.MustVariant(1.5)})
	require.NoError(t, err)
	_, err = decodeStored(appendPart([]byte{recordFormat}, nv))
	require.ErrorIs(t, err, errRecord, "no Variable")
	bad, err := ua.Encode(&storedRecord{Variable: ua.NewNumericNodeID(1, 7)})
	require.NoError(t, err)
	_, err = decodeStored(appendPart([]byte{recordFormat}, bad[:len(bad)-2]))
	require.ErrorIs(t, err, errRecord, "a body that does not decode")
}

// TestLoadStoredCorrupt: a stored record that does not decode is not
// loaded into the mirror (openPersistence quarantined it).
func TestLoadStoredCorrupt(t *testing.T) {
	p := &persistence{vars: map[string]*storedVar{}}
	p.loadStoredLocked("sv/x", []byte{recordFormat}, nil)
	require.Empty(t, p.vars)
}

// TestRekeyed: the records of a version that did not escape the names of a
// path are written under their keys, with those that reference them.
func TestRekeyed(t *testing.T) {
	t.Parallel()
	key := func(path string) string { return "pc/" + componentKey(path) }
	comp := func(refs []string, names ...string) []byte {
		v, err := encodeComponent(&compRecord{Kind: uint8(pubsub.KindReaderGroup), Path: names, Refs: refs})
		require.NoError(t, err)
		return v
	}
	endpoint := func(keys, paths []string, reader, writer string) []byte {
		v, err := encodeEndpoint(&epIdentity{Name: "E", Components: keys, Paths: paths}, &epBody{Reader: reader, Writer: writer})
		require.NoError(t, err)
		return v
	}
	quar := func(v []byte) []byte {
		b, err := ua.Encode(&qRecord{Key: "ep/y", Reason: "r", Retryable: true, Value: v})
		require.NoError(t, err)
		return appendPart(nil, b)
	}
	const (
		plain   = "ReaderGroup/Line/G"
		slash   = "ReaderGroup/Line/Cell/G"     // of a version that did not escape
		slashed = "ReaderGroup/Line%2FCell/G"   // its path, and that of percent in that version
		percent = "ReaderGroup/Line%252FCell/G" // the path of percent
		merged  = "ReaderGroup/M/%25"
		old     = "ReaderGroup/M/%"
		broken  = "ReaderGroup/B/%"
		junked  = "ReaderGroup/B/%25"
	)
	noBody := func(k, p string) []byte {
		ib, err := ua.Encode(&epIdentity{Name: "E", Components: []string{k}, Paths: []string{p}})
		require.NoError(t, err)
		return append(appendPart([]byte{recordFormat}, ib), 1, 2)
	}
	st := map[string][]byte{
		key(plain):   comp(nil, "Line", "G"),
		key(slash):   comp([]string{"ep/x"}, "Line/Cell", "G"),
		key(slashed): comp([]string{"ep/z"}, "Line%2FCell", "G"),
		key(old):     comp([]string{"ep/1", "ep/2"}, "M", "%"),
		key(merged):  comp([]string{"ep/2", "ep/3"}, "M", "%"),
		key(broken):  comp([]string{"ep/4"}, "B", "%"),
		key(junked):  {1},
		"pc/other":   comp(nil, "Not", "its key"),
		"pc/junk":    {0},
		"ep/x":       endpoint([]string{key(plain), key(slash)}, []string{plain, slash}, key(slash), key(plain)),
		"ep/z":       endpoint([]string{key(slashed)}, nil, "", key(slashed)),
		"ep/plain":   endpoint([]string{key(plain)}, []string{plain}, key(plain), ""),
		"ep/body":    noBody(key(slash), slash),
		"ep/junk":    {0},
		"q/y":        quar(endpoint([]string{key(old)}, []string{old}, key(old), "")),
		"q/plain":    quar(endpoint([]string{key(plain)}, []string{plain}, key(plain), "")),
		"q/junk":     {0},
	}
	b := rekeyed(st)
	want := map[string][]byte{
		key(slashed): comp([]string{"ep/x"}, "Line/Cell", "G"),
		key(percent): comp([]string{"ep/z"}, "Line%2FCell", "G"),
		key(merged):  comp([]string{"ep/2", "ep/3", "ep/1"}, "M", "%"),
		key(junked):  comp([]string{"ep/4"}, "B", "%"),
		"ep/x":       endpoint([]string{key(plain), key(slashed)}, []string{plain, slashed}, key(slashed), key(plain)),
		"ep/z":       endpoint([]string{key(percent)}, nil, "", key(percent)),
		"ep/body":    noBody(key(slashed), slashed),
		"q/y":        quar(endpoint([]string{key(merged)}, []string{merged}, key(merged), "")),
	}
	require.Equal(t, want, b.Puts)
	gone := []string{key(slash), key(old), key(broken)}
	slices.Sort(gone)
	require.Equal(t, gone, b.Deletes)
	for k, v := range b.Puts {
		st[k] = v
	}
	for _, k := range b.Deletes {
		delete(st, k)
	}
	require.True(t, rekeyed(st).Empty(), "once")
}
