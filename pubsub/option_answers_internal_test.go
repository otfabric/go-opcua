package pubsub

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// reentrantResolver is a FieldMetaDataResolver that calls the runtime and
// changes the variable it is given.
type reentrantResolver struct {
	*MemoryDataSource
	r *reentrancy
}

func (x reentrantResolver) FieldMetaData(v *ua.PublishedVariableDataType) *ua.FieldMetaData {
	x.r.check("resolver")
	v.AttributeID = 99
	_ = v.PublishedVariable.SetNamespace(99)
	if v.SubstituteValue != nil {
		*v.SubstituteValue = *ua.MustVariant(int32(99))
	}
	for _, q := range v.MetaDataProperties {
		if q != nil {
			q.Name = "changed"
		}
	}
	return &ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDInt32), DataType: ua.NewNumericNodeID(0, 6), ValueRank: -1}
}

// The FieldMetaDataResolver, WithDefaultSecurityKeyServices and
// WithNamespaceArray are asked before the lock of the runtime: they may call
// it.
func TestOptionAnswersOffLock(t *testing.T) {
	t.Parallel()
	r := &reentrancy{}
	p, err := New(nil, WithDataSource(reentrantResolver{NewMemoryDataSource(), r}),
		WithDefaultSecurityKeyServices(func() []*ua.EndpointDescription { r.check("defaults"); return nil }),
		WithNamespaceArray(func() []string { r.check("namespaces"); return []string{"http://opcfoundation.org/UA/", "urn:test"} }))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	r.rt.Store(p)
	step := func(site string, f func()) {
		t.Helper()
		r.reset()
		f()
		require.True(t, r.has(site), site)
	}

	pds := testPDS("pds")
	pds.DataSetMetaData = nil
	v0 := eoValue(pds.DataSetSource).(*ua.PublishedDataItemsDataType).PublishedData[0]
	v0.SubstituteValue = ua.MustVariant(int32(1))
	v0.MetaDataProperties = []*ua.QualifiedName{{NamespaceIndex: 0, Name: "EngineeringUnits"}, nil}
	ns := v0.PublishedVariable.Namespace()
	var pdsID ComponentID
	step("resolver", func() { pdsID, err = p.AddPublishedDataSet(pds); require.NoError(t, err) })
	require.Equal(t, ua.AttributeIDValue, v0.AttributeID, "the resolver changes a copy")
	require.Equal(t, ns, v0.PublishedVariable.Namespace())
	require.Equal(t, int32(1), v0.SubstituteValue.Value())
	require.Equal(t, "EngineeringUnits", v0.MetaDataProperties[0].Name)
	var conn, rg ComponentID
	step("defaults", func() { conn, err = p.AddConnection(memConnection("c", memURL(t), uint16(1))); require.NoError(t, err) })
	step("defaults", func() { _, err = p.AddWriterGroup(conn, WriterGroup("wg", 1, time.Second)); require.NoError(t, err) })
	step("defaults", func() { rg, err = p.AddReaderGroup(conn, ReaderGroup("rg")); require.NoError(t, err) })
	step("defaults", func() {
		_, err = p.AddDataSetReader(rg, DataSetReader("r", uint16(7), 10, 20, testMD))
		require.NoError(t, err)
	})
	step("namespaces", func() { require.NoError(t, p.Start(context.Background())) })
	step("namespaces", p.FillNamespaces)
	pds2 := testPDS("pds2")
	pds2.DataSetMetaData = nil
	step("namespaces", func() { _, err = p.AddPublishedDataSet(pds2); require.NoError(t, err) })
	require.Zero(t, r.stuck.Load())

	p.lock()
	defer p.unlock()
	md := p.comps[pdsID].(*publishedDataSet).md
	require.Equal(t, uint8(ua.TypeIDInt32), md.Fields[0].BuiltInType)
	require.Equal(t, "Field0", md.Fields[0].Name)
}

// Without a resolver, for a PublishedDataSet with fields, events or no
// configuration, nothing is resolved.
func TestResolveFieldsNone(t *testing.T) {
	t.Parallel()
	r := &reentrancy{}
	p, err := New(nil, WithDataSource(reentrantResolver{NewMemoryDataSource(), r}))
	require.NoError(t, err)
	require.Nil(t, p.resolveFields(nil))
	require.Nil(t, p.resolveFields(testPDS("with fields")))
	events := testPDS("events")
	events.DataSetMetaData = nil
	events.DataSetSource = ua.NewExtensionObject(&ua.PublishedEventsDataType{})
	require.Nil(t, p.resolveFields(events))
	plain, err := New(nil)
	require.NoError(t, err)
	bare := testPDS("bare")
	bare.DataSetMetaData = nil
	require.Nil(t, plain.resolveFields(bare))
	require.Len(t, p.resolveFields(bare), 3)
	// A variable that is missing or has no NodeId, which the runtime then
	// refuses.
	items := eoValue(bare.DataSetSource).(*ua.PublishedDataItemsDataType)
	items.PublishedData[1] = nil
	items.PublishedData[2].PublishedVariable = nil
	fields := p.resolveFields(bare)
	require.NotNil(t, fields[0])
	require.Nil(t, fields[1])
	require.Nil(t, fields[2])
	// More variables than fit into a DataSetMessage.
	items.PublishedData = make([]*ua.PublishedVariableDataType, math.MaxUint16+1)
	require.Nil(t, p.resolveFields(bare))
}

// New asks the resolver and the default Security Key Services for its
// configuration.
func TestOptionAnswersNew(t *testing.T) {
	t.Parallel()
	var resolved, defaults atomic.Int32
	r := &reentrancy{}
	pds := testPDS("pds")
	pds.DataSetMetaData = nil
	p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{pds}, memConnection("c", memURL(t), uint16(1))),
		WithDataSource(countingResolver{reentrantResolver{NewMemoryDataSource(), r}, &resolved}),
		WithDefaultSecurityKeyServices(func() []*ua.EndpointDescription { defaults.Add(1); return nil }))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.Equal(t, int32(3), resolved.Load())
	require.Equal(t, int32(1), defaults.Load())
}

// countingResolver counts the variables it is asked about.
type countingResolver struct {
	reentrantResolver
	n *atomic.Int32
}

func (x countingResolver) FieldMetaData(v *ua.PublishedVariableDataType) *ua.FieldMetaData {
	x.n.Add(1)
	return x.reentrantResolver.FieldMetaData(v)
}
