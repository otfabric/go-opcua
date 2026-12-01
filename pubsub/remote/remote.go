// SPDX-License-Identifier: MIT

// Package remote configures the PubSub of an OPC UA server through the
// methods of its PublishSubscribe information model (Part 14 §9):
// AddConnection, AddWriterGroup, AddDataSetWriter, AddReaderGroup,
// AddDataSetReader, AddPublishedDataItems, their Remove counterparts and
// the Enable and Disable methods of the PubSubStatus objects.
//
// It works with any server that implements the model: the methods are
// looked up by BrowseName, of namespace 0, below the object they are called on, so both the
// NodeIds of the type's method declarations (open62541, this module's
// server) and instance method nodes are found.
package remote

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/internal/nodeids"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// Well-known nodes of the PublishSubscribe object.
var (
	// PublishSubscribe is the PublishSubscribe object (i=14443); it is the
	// component of the runtime itself for Enable, Disable and State.
	PublishSubscribe = ua.NewNumericNodeID(0, id.PublishSubscribe)
	// PublishedDataSets is the folder of the published data sets.
	PublishedDataSets = ua.NewNumericNodeID(0, id.PublishSubscribePublishedDataSets)
)

// Client calls the PubSub configuration methods of a server. A configuration with a
// credential, such as the password of a broker in its ConnectionProperties, is sent
// over an encrypted channel only: else the call fails with uamethod.ErrNotEncrypted before
// anything is sent.
type Client struct {
	c *opcua.Client

	mu      sync.Mutex
	session *opcua.Session // of methods
	methods map[string]*ua.NodeID
}

// New returns a Client that uses the session of c.
func New(c *opcua.Client) *Client {
	return &Client{c: c}
}

// Component is a PubSub component found in the address space.
type Component struct {
	NodeID *ua.NodeID
	Name   string
}

// method finds the method name of an object: a forward HasComponent
// reference to a Method with that BrowseName, or the fallback. It is known for the
// session: NodeIds may change with the server of the next one.
func (r *Client) method(ctx context.Context, obj *ua.NodeID, name string, fallback uint32) (*ua.NodeID, error) {
	key := obj.String() + "\x00" + name
	s := r.c.Session()
	r.mu.Lock()
	if r.session != s {
		r.session, r.methods = s, map[string]*ua.NodeID{}
	}
	m := r.methods[key]
	r.mu.Unlock()
	if m != nil {
		return m, nil
	}
	refs, err := r.c.Node(obj).References(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassMethod, true)
	if err != nil {
		return nil, err
	}
	m = ua.NewNumericNodeID(0, fallback)
	for _, ref := range refs {
		if n := nodeids.Target(ref); n != nil && ref.BrowseName != nil && *ref.BrowseName == (ua.QualifiedName{Name: name}) {
			m = n
			break
		}
	}
	r.mu.Lock()
	if r.session == s {
		r.methods[key] = m
	}
	r.mu.Unlock()
	return m, nil
}

// Error is the Bad status a method call returned.
type Error struct {
	Method string
	Status ua.StatusCode
}

func (e *Error) Error() string { return fmt.Sprintf("remote: %s: %v", e.Method, e.Status) }

// Unwrap returns the status, so errors.Is(err, ua.StatusBadXxx) holds.
func (e *Error) Unwrap() error { return e.Status }

// mayBeSent checks that v has no credential, such as the password of a broker, or that
// the channel of c is encrypted. The server refuses it too
// (Bad_SecurityModeInsufficient), but then it has been sent.
func mayBeSent(c *opcua.Client, name string, v any) error {
	if err := credentials.Send(c, name, v); err != nil {
		return fmt.Errorf("remote: %w", err)
	}
	return nil
}

func (r *Client) call(ctx context.Context, obj *ua.NodeID, name string, fallback uint32, outputs int, args ...*ua.Variant) ([]*ua.Variant, error) {
	if err := mayBeSent(r.c, name, args); err != nil {
		return nil, err
	}
	m, err := r.method(ctx, obj, name, fallback)
	if err != nil {
		return nil, err
	}
	res, err := r.c.Call(ctx, &ua.CallMethodRequest{ObjectID: obj, MethodID: m, InputArguments: args})
	if err != nil {
		return nil, err
	}
	if res.StatusCode != ua.StatusOK {
		return nil, &Error{Method: name, Status: res.StatusCode}
	}
	if len(res.OutputArguments) < outputs {
		return nil, fmt.Errorf("remote: %s: %d output arguments, want %d", name, len(res.OutputArguments), outputs)
	}
	return res.OutputArguments, nil
}

// unpack sets o, the Output of a generated Method contract, from the output
// arguments of a call. An error is a wrapped *uamethod.ArgumentError: an
// output of another built-in type, ValueRank or Structure than declared, or
// more outputs (OPC 10000-4 §5.12.2.2).
func unpack(o interface{ Unpack([]*ua.Variant) error }, out []*ua.Variant) error {
	if err := o.Unpack(out); err != nil {
		return fmt.Errorf("remote: %w", err)
	}
	return nil
}

// addCall calls a Method that adds a component: its only output is the
// NodeId of the component.
func (r *Client) addCall(ctx context.Context, obj *ua.NodeID, m *uamethod.Method, method uint32, in []*ua.Variant, o interface{ Unpack([]*ua.Variant) error }) error {
	out, err := r.call(ctx, obj, m.Name, method, 1, in...)
	if err != nil {
		return err
	}
	return unpack(o, out)
}

// nullOutputs returns out with the null Variants after the first output
// replaced by the null values of null, the Pack of the zero Output:
// "applications shall not rely on this distinction" (OPC 10000-6 §5.1.9).
// The NodeId of the component, the first output, is required.
func nullOutputs(out, null []*ua.Variant) []*ua.Variant {
	vs := slices.Clone(out)
	for i := 1; i < min(len(vs), len(null)); i++ {
		if vs[i] == nil || vs[i].Type() == ua.TypeIDNull {
			vs[i] = null[i]
		}
	}
	return vs
}

// AddConnection adds a PubSubConnection (with its groups, writers and
// readers) and returns the NodeId of its object.
func (r *Client) AddConnection(ctx context.Context, cfg *ua.PubSubConnectionDataType) (*ua.NodeID, error) {
	in := uamethod.PublishSubscribeTypeAddConnectionInput{Configuration: cfg}
	var out uamethod.PublishSubscribeTypeAddConnectionOutput
	if err := r.addCall(ctx, PublishSubscribe, uamethod.PublishSubscribeTypeAddConnection, id.PublishSubscribeAddConnection, in.Pack(), &out); err != nil {
		return nil, err
	}
	return out.ConnectionID, nil
}

// RemoveConnection removes a PubSubConnection.
func (r *Client) RemoveConnection(ctx context.Context, conn *ua.NodeID) error {
	in := uamethod.PublishSubscribeTypeRemoveConnectionInput{ConnectionID: conn}
	_, err := r.call(ctx, PublishSubscribe, uamethod.PublishSubscribeTypeRemoveConnection.Name, id.PublishSubscribeRemoveConnection, 0, in.Pack()...)
	return err
}

// AddWriterGroup adds a WriterGroup to the connection conn.
func (r *Client) AddWriterGroup(ctx context.Context, conn *ua.NodeID, cfg *ua.WriterGroupDataType) (*ua.NodeID, error) {
	in := uamethod.PubSubConnectionTypeAddWriterGroupInput{Configuration: cfg}
	var out uamethod.PubSubConnectionTypeAddWriterGroupOutput
	if err := r.addCall(ctx, conn, uamethod.PubSubConnectionTypeAddWriterGroup, uamethod.PubSubConnectionTypeAddWriterGroup.ID, in.Pack(), &out); err != nil {
		return nil, err
	}
	return out.GroupID, nil
}

// AddReaderGroup adds a ReaderGroup to the connection conn.
func (r *Client) AddReaderGroup(ctx context.Context, conn *ua.NodeID, cfg *ua.ReaderGroupDataType) (*ua.NodeID, error) {
	in := uamethod.PubSubConnectionTypeAddReaderGroupInput{Configuration: cfg}
	var out uamethod.PubSubConnectionTypeAddReaderGroupOutput
	if err := r.addCall(ctx, conn, uamethod.PubSubConnectionTypeAddReaderGroup, uamethod.PubSubConnectionTypeAddReaderGroup.ID, in.Pack(), &out); err != nil {
		return nil, err
	}
	return out.GroupID, nil
}

// RemoveGroup removes a WriterGroup or ReaderGroup of the connection conn.
func (r *Client) RemoveGroup(ctx context.Context, conn, group *ua.NodeID) error {
	in := uamethod.PubSubConnectionTypeRemoveGroupInput{GroupID: group}
	_, err := r.call(ctx, conn, uamethod.PubSubConnectionTypeRemoveGroup.Name, uamethod.PubSubConnectionTypeRemoveGroup.ID, 0, in.Pack()...)
	return err
}

// AddDataSetWriter adds a DataSetWriter to the WriterGroup group.
func (r *Client) AddDataSetWriter(ctx context.Context, group *ua.NodeID, cfg *ua.DataSetWriterDataType) (*ua.NodeID, error) {
	in := uamethod.WriterGroupTypeAddDataSetWriterInput{Configuration: cfg}
	var out uamethod.WriterGroupTypeAddDataSetWriterOutput
	if err := r.addCall(ctx, group, uamethod.WriterGroupTypeAddDataSetWriter, uamethod.WriterGroupTypeAddDataSetWriter.ID, in.Pack(), &out); err != nil {
		return nil, err
	}
	return out.DataSetWriterNodeID, nil
}

// RemoveDataSetWriter removes a DataSetWriter of the WriterGroup group.
func (r *Client) RemoveDataSetWriter(ctx context.Context, group, writer *ua.NodeID) error {
	in := uamethod.WriterGroupTypeRemoveDataSetWriterInput{DataSetWriterNodeID: writer}
	_, err := r.call(ctx, group, uamethod.WriterGroupTypeRemoveDataSetWriter.Name, uamethod.WriterGroupTypeRemoveDataSetWriter.ID, 0, in.Pack()...)
	return err
}

// AddDataSetReader adds a DataSetReader to the ReaderGroup group.
func (r *Client) AddDataSetReader(ctx context.Context, group *ua.NodeID, cfg *ua.DataSetReaderDataType) (*ua.NodeID, error) {
	in := uamethod.ReaderGroupTypeAddDataSetReaderInput{Configuration: cfg}
	var out uamethod.ReaderGroupTypeAddDataSetReaderOutput
	if err := r.addCall(ctx, group, uamethod.ReaderGroupTypeAddDataSetReader, uamethod.ReaderGroupTypeAddDataSetReader.ID, in.Pack(), &out); err != nil {
		return nil, err
	}
	return out.DataSetReaderNodeID, nil
}

// RemoveDataSetReader removes a DataSetReader of the ReaderGroup group.
func (r *Client) RemoveDataSetReader(ctx context.Context, group, reader *ua.NodeID) error {
	in := uamethod.ReaderGroupTypeRemoveDataSetReaderInput{DataSetReaderNodeID: reader}
	_, err := r.call(ctx, group, uamethod.ReaderGroupTypeRemoveDataSetReader.Name, uamethod.ReaderGroupTypeRemoveDataSetReader.ID, 0, in.Pack()...)
	return err
}

// PublishedDataItemsResult is the result of AddPublishedDataItems.
type PublishedDataItemsResult struct {
	DataSetNodeID        *ua.NodeID
	ConfigurationVersion *ua.ConfigurationVersionDataType
	// AddResults has one status per variable; variables with a Bad status
	// were not added.
	AddResults []ua.StatusCode
}

// AddPublishedDataItems adds a PublishedDataItems data set. aliases are the
// field names, one per variable; flags may be nil or one per variable
// (ua.DataSetFieldFlagsPromotedField).
func (r *Client) AddPublishedDataItems(ctx context.Context, name string, aliases []string, flags []ua.DataSetFieldFlags, vars []*ua.PublishedVariableDataType) (*PublishedDataItemsResult, error) {
	in := uamethod.DataSetFolderTypeAddPublishedDataItemsInput{
		Name: name,
		// None are an empty array, not the null array.
		FieldNameAliases: append([]string{}, aliases...),
		FieldFlags:       make([]uint16, len(flags)),
		VariablesToAdd:   append([]*ua.PublishedVariableDataType{}, vars...),
	}
	for i, f := range flags {
		in.FieldFlags[i] = uint16(f)
	}
	m := uamethod.DataSetFolderTypeAddPublishedDataItems
	out, err := r.call(ctx, PublishedDataSets, m.Name, m.ID, 3, in.Pack()...)
	if err != nil {
		return nil, err
	}
	var o uamethod.DataSetFolderTypeAddPublishedDataItemsOutput
	if err := unpack(&o, nullOutputs(out, o.Pack())); err != nil {
		return nil, err
	}
	return &PublishedDataItemsResult{DataSetNodeID: o.DataSetNodeID, ConfigurationVersion: o.ConfigurationVersion, AddResults: o.AddResults}, nil
}

// AddPublishedDataItemsTemplate adds a PublishedDataItems data set with
// given DataSetMetaData (one field per variable). It returns the NodeId of
// the data set and one status per variable.
func (r *Client) AddPublishedDataItemsTemplate(ctx context.Context, name string, md *ua.DataSetMetaDataType, vars []*ua.PublishedVariableDataType) (*ua.NodeID, []ua.StatusCode, error) {
	in := uamethod.DataSetFolderTypeAddPublishedDataItemsTemplateInput{
		Name: name, DataSetMetaData: md,
		// None are an empty array, not the null array.
		VariablesToAdd: append([]*ua.PublishedVariableDataType{}, vars...),
	}
	m := uamethod.DataSetFolderTypeAddPublishedDataItemsTemplate
	out, err := r.call(ctx, PublishedDataSets, m.Name, m.ID, 2, in.Pack()...)
	if err != nil {
		return nil, nil, err
	}
	var o uamethod.DataSetFolderTypeAddPublishedDataItemsTemplateOutput
	if err := unpack(&o, nullOutputs(out, o.Pack())); err != nil {
		return nil, nil, err
	}
	return o.DataSetNodeID, o.AddResults, nil
}

// RemovePublishedDataSet removes a published data set (and its writers).
func (r *Client) RemovePublishedDataSet(ctx context.Context, dataSet *ua.NodeID) error {
	in := uamethod.DataSetFolderTypeRemovePublishedDataSetInput{DataSetNodeID: dataSet}
	_, err := r.call(ctx, PublishedDataSets, uamethod.DataSetFolderTypeRemovePublishedDataSet.Name, uamethod.DataSetFolderTypeRemovePublishedDataSet.ID, 0, in.Pack()...)
	return err
}

// child returns the target of a forward hierarchical reference of obj with
// the given BrowseName of namespace 0, or of another one if anyNamespace.
func (r *Client) child(ctx context.Context, obj *ua.NodeID, name string, anyNamespace bool) (*ua.NodeID, error) {
	refs, err := r.c.Node(obj).References(ctx, id.HierarchicalReferences, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	if err != nil {
		return nil, err
	}
	var other *ua.NodeID
	for _, ref := range refs {
		n := nodeids.Target(ref)
		switch {
		case n == nil || ref.BrowseName == nil || ref.BrowseName.Name != name:
		case ref.BrowseName.NamespaceIndex == 0:
			return n, nil
		case anyNamespace && other == nil:
			other = n
		}
	}
	if other != nil {
		return other, nil
	}
	return nil, fmt.Errorf("remote: %v has no child %q: %w", obj, name, ua.StatusBadNotFound)
}

func (r *Client) status(ctx context.Context, component *ua.NodeID) (*ua.NodeID, error) {
	if component == nil {
		component = PublishSubscribe
	}
	return r.child(ctx, component, "Status", false)
}

// Enable enables a component (connection, group, writer, reader, or the
// PublishSubscribe object itself) with the Enable method of its Status.
func (r *Client) Enable(ctx context.Context, component *ua.NodeID) error {
	st, err := r.status(ctx, component)
	if err != nil {
		return err
	}
	_, err = r.call(ctx, st, uamethod.PubSubStatusTypeEnable.Name, uamethod.PubSubStatusTypeEnable.ID, 0)
	return err
}

// Disable disables a component with the Disable method of its Status.
func (r *Client) Disable(ctx context.Context, component *ua.NodeID) error {
	st, err := r.status(ctx, component)
	if err != nil {
		return err
	}
	_, err = r.call(ctx, st, uamethod.PubSubStatusTypeDisable.Name, uamethod.PubSubStatusTypeDisable.ID, 0)
	return err
}

// State reads the Status.State of a component (nil: PublishSubscribe).
func (r *Client) State(ctx context.Context, component *ua.NodeID) (ua.PubSubState, error) {
	st, err := r.status(ctx, component)
	if err != nil {
		return 0, err
	}
	state, err := r.child(ctx, st, "State", false)
	if err != nil {
		return 0, err
	}
	v, err := r.c.Node(state).Value(ctx)
	if err != nil {
		return 0, err
	}
	switch x := v.Value().(type) {
	case int32:
		return ua.PubSubState(x), nil
	case uint32:
		return ua.PubSubState(x), nil
	}
	return 0, fmt.Errorf("remote: State is %T", v.Value())
}

// Property reads a property (or variable component) of a component, for
// example "PublisherId" of a connection or "DataSetMetaData" of a reader: that with
// the BrowseName name of namespace 0, or of another one if there is none.
func (r *Client) Property(ctx context.Context, component *ua.NodeID, name string) (*ua.Variant, error) {
	n, err := r.child(ctx, component, name, true)
	if err != nil {
		return nil, err
	}
	return r.c.Node(n).Value(ctx)
}

func (r *Client) children(ctx context.Context, parent *ua.NodeID, refType uint32, typeDef uint32) ([]Component, error) {
	refs, err := r.c.Node(parent).References(ctx, refType, ua.BrowseDirectionForward, ua.NodeClassObject, true)
	if err != nil {
		return nil, err
	}
	var out []Component
	for _, ref := range refs {
		n := nodeids.Target(ref)
		if n == nil || ref.BrowseName == nil {
			continue
		}
		if typeDef != 0 && ref.TypeDefinition != nil && ref.TypeDefinition.NodeID != nil {
			if td := nodeids.Local(ref.TypeDefinition); td == nil || td.Namespace() != 0 || td.IntID() != typeDef {
				continue
			}
		}
		out = append(out, Component{NodeID: n, Name: ref.BrowseName.Name})
	}
	return out, nil
}

// Connections lists the PubSubConnections of the server.
func (r *Client) Connections(ctx context.Context) ([]Component, error) {
	return r.children(ctx, PublishSubscribe, id.HasComponent, id.PubSubConnectionType)
}

// WriterGroups lists the WriterGroups of a connection.
func (r *Client) WriterGroups(ctx context.Context, conn *ua.NodeID) ([]Component, error) {
	return r.children(ctx, conn, id.HasComponent, id.WriterGroupType)
}

// ReaderGroups lists the ReaderGroups of a connection.
func (r *Client) ReaderGroups(ctx context.Context, conn *ua.NodeID) ([]Component, error) {
	return r.children(ctx, conn, id.HasComponent, id.ReaderGroupType)
}

// DataSetWriters lists the DataSetWriters of a WriterGroup.
func (r *Client) DataSetWriters(ctx context.Context, group *ua.NodeID) ([]Component, error) {
	return r.children(ctx, group, id.HasComponent, id.DataSetWriterType)
}

// DataSetReaders lists the DataSetReaders of a ReaderGroup.
func (r *Client) DataSetReaders(ctx context.Context, group *ua.NodeID) ([]Component, error) {
	return r.children(ctx, group, id.HasComponent, id.DataSetReaderType)
}

// PublishedDataSets lists the published data sets of the server.
func (r *Client) PublishedDataSets(ctx context.Context) ([]Component, error) {
	return r.children(ctx, PublishedDataSets, id.HasComponent, 0)
}
