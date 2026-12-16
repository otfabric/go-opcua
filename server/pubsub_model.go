// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/eth"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// PubSubNamespaceURI is the namespace of the nodes of the PubSub components
// (connections, groups, writers, readers, published data sets).
const PubSubNamespaceURI = "urn:otfabric:go-opcua:pubsub"

// pubsubModel is the PublishSubscribe information model of a server.
type pubsubModel struct {
	s      *Server
	rt     *pubsub.PubSub
	ns     *NodeNameSpace
	root   *Node // PublishSubscribe (i=14443)
	pdsDir *Node // PublishSubscribe.PublishedDataSets (i=17371)
	comps  map[pubsub.ComponentID]*psComp
	byNode map[string]pubsub.ComponentID
	file   *configFile // PublishSubscribe.PubSubConfiguration
	// credentials is the KeyCredentialConfiguration folder, nil without
	// KeyCredentials.
	credentials *Node
}

// psComp is the representation of one component.
type psComp struct {
	id      pubsub.ComponentID
	kind    pubsub.ComponentKind
	obj     *Node
	status  *Node // the Status object
	parent  *Node
	refType uint32
	nodes   []*ua.NodeID
	methods [][2]*ua.NodeID
	version *ua.NodeID // GroupVersion of a WriterGroup
	// publisher is the PublisherId of a connection.
	publisher *ua.NodeID
	pds       *psComp // the published data set of a writer
	sds       *Node   // SubscribedDataSet of a reader
	mirror    *Node
	mvars     map[string]*Node
	mirrored  *ua.DataSetMetaDataType // the DataSetMetaData of mvars
}

// maxMirrorVariables is the number of Variables a mirrored DataSet has at most
// beside those of the fields it is received with. It is a limit of this library.
const maxMirrorVariables = 1<<16 - 1

// ownNode replaces a namespace 0 node by a copy of it that this server may
// change, so that changes do not reach nodes shared with other servers.
func (s *Server) ownNode(nid uint32) *Node {
	n := s.Node(ua.NewNumericNodeID(0, nid))
	if n == nil {
		return nil
	}
	n.mu.RLock()
	cp := &Node{
		id:              n.id,
		attr:            n.cloneAttr(),
		refs:            slices.Clone(n.refs),
		val:             n.val,
		appVal:          n.appVal,
		appFn:           n.appFn,
		rolePermissions: n.rolePermissions,
		// The copy has the access of the node (Part 3 §5.2.9, §5.2.11).
		noDefaultPermissions: n.noDefaultPermissions,
		inheritRestrictions:  n.inheritRestrictions,
		minPermissions:       n.minPermissions,
		minRestrictions:      n.minRestrictions,
		sessionRoles:         n.sessionRoles,
		writer:               n.writer,
	}
	n.mu.RUnlock()
	return s.ns0().AddNode(cp)
}

func hasForwardRef(n *Node, target *ua.NodeID, refType uint32) bool {
	for _, r := range n.refsSnapshot() {
		if r != nil && r.IsForward && r.NodeID != nil && r.ReferenceTypeID != nil && standardID(r.ReferenceTypeID) == refType && r.NodeID.NodeID.Equal(target) {
			return true
		}
	}
	return false
}

// addMethodRef references a namespace 0 method node from an object, as
// open62541 does for the methods of PubSub instances.
func (s *Server) addMethodRef(obj *Node, method uint32) {
	mn := s.Node(ua.NewNumericNodeID(0, method))
	if mn == nil || hasForwardRef(obj, mn.ID(), id.HasComponent) {
		return
	}
	obj.AddRef(mn, RefTypeIDHasComponent, true)
}

func (s *Server) unregisterMethod(objectID, methodID *ua.NodeID) {
	s.mu.Lock()
	s.unregisterKeyLocked(methodKey(objectID, methodID))
	s.mu.Unlock()
}

// unregisterKeyLocked unregisters the handler of a methodKey. s.mu must be held.
func (s *Server) unregisterKeyLocked(key string) {
	delete(s.methods, key)
	delete(s.methodGens, key)
	delete(s.methodKinds, key)
	delete(s.refusedCalls, key)
	delete(s.refusedObservers, key)
	delete(s.callPrivileges, key)
}

// BuildPubSubModel publishes the PubSub runtime in the address space now,
// as Start does: the PublishSubscribe Object, its Methods and the Objects
// of the components, which then have their NodeIds ([Server.PubSubNodeID]).
// An application that needs those NodeIds before Start (a companion
// specification that restores References to components, as the persistent
// ConnectionEndpoints of OPC UA FX do) calls it; Start does not build the
// model again. It needs a server with a PubSub runtime (WithPubSub). With
// [WithPubSubStore] it restores the stored configuration first, and fails
// when that fails.
func (s *Server) BuildPubSubModel() error {
	if s.PubSub() == nil {
		return errors.New("server: pubsub: no runtime: it needs WithPubSub")
	}
	if err := s.restorePubSub(); err != nil {
		return err
	}
	return s.buildPubSubModel()
}

// pubsubNamespace returns the namespace of the information model, which it adds
// once.
func (s *Server) pubsubNamespace() *NodeNameSpace {
	for _, x := range s.spaceList() {
		if ns, ok := x.(*NodeNameSpace); ok && ns.Name() == PubSubNamespaceURI {
			return ns
		}
	}
	return NewNodeNameSpace(s, PubSubNamespaceURI)
}

// buildPubSubModel publishes the runtime in the address space.
func (s *Server) buildPubSubModel() error {
	s.ps.mu.Lock()
	defer s.ps.mu.Unlock()
	if s.ps.model != nil {
		return nil
	}
	rt := s.ps.rt
	root := s.ownNode(id.PublishSubscribe)
	pdsDir := s.ownNode(id.PublishSubscribePublishedDataSets)
	status := s.ownNode(id.PublishSubscribeStatus)
	state := s.ownNode(id.PublishSubscribeStatusState)
	if root == nil || pdsDir == nil || status == nil || state == nil {
		return errors.New("server: pubsub: the PublishSubscribe object is missing from namespace 0")
	}
	m := &pubsubModel{s: s, rt: rt, ns: s.pubsubNamespace(), root: root, pdsDir: pdsDir,
		comps: map[pubsub.ComponentID]*psComp{}, byNode: map[string]pubsub.ComponentID{}}
	if err := m.buildKeyCredentials(); err != nil {
		return err
	}

	state.mu.Lock()
	state.setValueFuncLocked(m.stateValue(pubsub.Root), state.appVal)
	state.mu.Unlock()
	m.serve(nil, status, uamethod.PubSubStatusTypeEnable, m.setEnabled(pubsub.Root, true))
	m.serve(nil, status, uamethod.PubSubStatusTypeDisable, m.setEnabled(pubsub.Root, false))

	m.buildConfigFile()
	// The PublishSubscribe Object has Method nodes of its own.
	s.registerAuditedModuleMethod(root.ID(), ua.NewNumericNodeID(0, id.PublishSubscribeAddConnection), m.change(uamethod.PublishSubscribeTypeAddConnection.Name, m.addConnection), withoutSecretProperties)
	s.registerAuditedModuleMethod(root.ID(), ua.NewNumericNodeID(0, id.PublishSubscribeRemoveConnection), m.change(uamethod.PublishSubscribeTypeRemoveConnection.Name, m.removeConnection), withoutSecretProperties)
	m.serve(nil, pdsDir, uamethod.DataSetFolderTypeAddPublishedDataItems, m.addPublishedDataItems)
	m.serve(nil, pdsDir, uamethod.DataSetFolderTypeAddPublishedDataItemsTemplate, m.addPublishedDataItemsTemplate)
	m.serve(nil, pdsDir, uamethod.DataSetFolderTypeRemovePublishedDataSet, m.removePublishedDataSet)

	if n := s.ownNode(id.PublishSubscribeSupportedTransportProfiles); n != nil {
		dv := DataValueFromValue(supportedTransportProfiles())
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue { return dv }, n.appVal)
		n.mu.Unlock()
	}
	if n := s.ownNode(id.PublishSubscribeDefaultDatagramPublisherID); n != nil {
		dv := DataValueFromValue(rt.DefaultPublisherID("").Value())
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue { return dv }, n.appVal)
		n.mu.Unlock()
	}
	m.setCapabilities()
	m.bindRootDiagnostics()
	s.restrictPubSubMethods()

	// Published data sets first: writers reference them.
	comps := rt.Components()
	for _, c := range comps {
		if c.Kind == pubsub.KindPublishedDataSet {
			m.add(c)
		}
	}
	for _, c := range comps {
		m.add(c)
	}
	s.ps.model = m
	return nil
}

// setCapabilities fills the PubSubCapablities properties. Zero means no
// limit.
func (m *pubsubModel) setCapabilities() {
	caps := m.s.Node(ua.NewNumericNodeID(0, id.PublishSubscribePubSubCapablities))
	if caps == nil {
		return
	}
	values := map[string]any{
		"MaxNetworkMessageSizeDatagram": uint32(65507),
		"MaxNetworkMessageSizeBroker":   uint32(1 << 20),
		"SupportSecurityKeyPull":        true,
		"SupportSecurityKeyPush":        true,
		"SupportSecurityKeyServer":      true,
	}
	for _, r := range caps.refsSnapshot() {
		if r == nil || !r.IsForward || r.ReferenceTypeID == nil || standardID(r.ReferenceTypeID) != id.HasProperty || r.NodeID == nil || r.NodeID.NodeID.Namespace() != 0 {
			continue
		}
		n := m.s.ownNode(r.NodeID.NodeID.IntID())
		if n == nil {
			continue
		}
		v, ok := values[r.BrowseName.Name]
		if !ok {
			v = uint32(0)
		}
		dv := DataValueFromValue(v)
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue { return dv }, n.appVal)
		n.mu.Unlock()
	}
}

// onPubSubEvent keeps the information model in line with the runtime.
func (s *Server) onPubSubEvent(ev pubsub.Event) {
	s.ps.mu.Lock()
	defer s.ps.mu.Unlock()
	m := s.ps.model
	if m == nil {
		return
	}
	if ev.Type != pubsub.EventStateChanged || ev.OldState == ua.PubSubStateDisabled || ev.Component.State == ua.PubSubStateDisabled {
		s.notePubSubSoon() // if it was not changed in the PubSub transaction
	}
	switch ev.Type {
	case pubsub.EventAdded:
		m.add(ev.Component)
		if n := m.comps[ev.Component.Parent]; n != nil && n.publisher != nil && ev.Component.Kind == pubsub.KindWriterGroup {
			s.notifyLater(n.publisher)
		}
	case pubsub.EventRemoved:
		m.remove(ev.Component.ID)
	case pubsub.EventStateChanged:
		if n := m.comps[ev.Component.ID]; n != nil && n.obj != nil {
			s.notifyLater(n.obj.ID())
		}
	case pubsub.EventGroupVersionChanged:
		if n := m.comps[ev.Component.ID]; n != nil && n.version != nil {
			s.notifyLater(n.version)
		}
	}
}

// groupVersion is the GroupVersion of a WriterGroup: the one that is published,
// also while a change is in progress.
func (m *pubsubModel) groupVersion(g pubsub.ComponentID) ValueFunc {
	return func() *ua.DataValue {
		v, err := m.rt.GroupVersion(g)
		if err != nil {
			return badValue(ua.StatusBadNodeIDUnknown)
		}
		return DataValueFromValue(v)
	}
}

// PubSubNodeID returns the NodeId of the object of a PubSub component in the
// information model.
func (s *Server) PubSubNodeID(c pubsub.ComponentID) (*ua.NodeID, bool) {
	s.ps.mu.Lock()
	defer s.ps.mu.Unlock()
	m := s.ps.model
	if m == nil {
		return nil, false
	}
	if c == pubsub.Root {
		return m.root.ID(), true
	}
	if n := m.comps[c]; n != nil {
		return n.obj.ID(), true
	}
	return nil, false
}

// PubSubComponentID returns the PubSub component of an object of the
// information model.
func (s *Server) PubSubComponentID(nodeID *ua.NodeID) (pubsub.ComponentID, bool) {
	s.ps.mu.Lock()
	defer s.ps.mu.Unlock()
	if s.ps.model == nil || nodeID == nil {
		return 0, false
	}
	c, ok := s.ps.model.byNode[nodeID.String()]
	return c, ok
}

func (m *pubsubModel) stateValue(c pubsub.ComponentID) ValueFunc {
	return func() *ua.DataValue {
		st, err := m.rt.State(c)
		if err != nil {
			return badValue(ua.StatusBadNodeIDUnknown)
		}
		return DataValueFromValue(int32(st))
	}
}

func (m *pubsubModel) nextID() *ua.NodeID {
	return ua.NewNumericNodeID(m.ns.ID(), m.ns.GetNextNodeID())
}

func (m *pubsubModel) typeDef(n *Node, t uint32) {
	if tn := m.s.Node(ua.NewNumericNodeID(0, t)); tn != nil {
		n.AddRef(tn, RefType(id.HasTypeDefinition), true)
	}
}

// object creates an object node below parent.
func (m *pubsubModel) object(c *psComp, parent *Node, refType uint32, name string, nsIndex uint16, typeDef uint32) *Node {
	n := NewNode(m.nextID(), Attributes{
		ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassObject)),
		ua.AttributeIDBrowseName:    DataValueFromValue(&ua.QualifiedName{NamespaceIndex: nsIndex, Name: name}),
		ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:   DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDEventNotifier: DataValueFromValue(byte(0)),
	}, nil, nil)
	m.ns.AddNode(n)
	// Recorded before the references, whose model changes are reported to
	// application code: the node goes with c also when a report does not
	// return.
	c.nodes = append(c.nodes, n.ID())
	m.typeDef(n, typeDef)
	linkChild(parent, n, refType)
	return n
}

// variable creates a variable (a property with HasProperty) below parent.
func (m *pubsubModel) variable(c *psComp, parent *Node, refType uint32, name string, dataType uint32, valueRank int32, val ValueFunc) *Node {
	return m.variableNS(c, parent, refType, 0, name, dataType, valueRank, val)
}

// variableNS creates a variable whose BrowseName is in namespace nsIndex.
func (m *pubsubModel) variableNS(c *psComp, parent *Node, refType uint32, nsIndex uint16, name string, dataType uint32, valueRank int32, val ValueFunc) *Node {
	typeDef := uint32(id.BaseDataVariableType)
	if refType == id.HasProperty {
		typeDef = id.PropertyType
	}
	return m.variableT(c, parent, refType, nsIndex, name, dataType, valueRank, typeDef, val)
}

// variableT creates a variable of the given VariableType.
func (m *pubsubModel) variableT(c *psComp, parent *Node, refType uint32, nsIndex uint16, name string, dataType uint32, valueRank int32, typeDef uint32, val ValueFunc) *Node {
	n := NewNode(m.nextID(), Attributes{
		ua.AttributeIDNodeClass:       DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:      DataValueFromValue(&ua.QualifiedName{NamespaceIndex: nsIndex, Name: name}),
		ua.AttributeIDDisplayName:     DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:     DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDDataType:        DataValueFromValue(ua.NewNumericExpandedNodeID(0, dataType)),
		ua.AttributeIDValueRank:       DataValueFromValue(valueRank),
		ua.AttributeIDAccessLevel:     DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
		ua.AttributeIDUserAccessLevel: DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
	}, nil, val).serverValue()
	m.ns.AddNode(n)
	c.nodes = append(c.nodes, n.ID()) // as in object
	m.typeDef(n, typeDef)
	linkChild(parent, n, refType)
	return n
}

// madeChild returns the child of parent with the BrowseName name that c
// made, nil if there is none. A node whose making reported a model change
// that did not return is not known to c otherwise.
func (m *pubsubModel) madeChild(c *psComp, parent *Node, name string) *Node {
	for _, r := range parent.refsSnapshot() {
		if r == nil || !r.IsForward || r.BrowseName == nil || r.BrowseName.Name != name || r.NodeID == nil || r.NodeID.NodeID == nil {
			continue
		}
		if slices.ContainsFunc(c.nodes, r.NodeID.NodeID.Equal) {
			return m.s.Node(r.NodeID.NodeID)
		}
	}
	return nil
}

func static(v any) ValueFunc {
	dv := DataValueFromValue(v)
	return func() *ua.DataValue { return dv }
}

func eos[T any](xs []*T) []*ua.ExtensionObject {
	out := make([]*ua.ExtensionObject, 0, len(xs))
	for _, x := range xs {
		if x != nil {
			out = append(out, ua.NewExtensionObject(x))
		}
	}
	return out
}

// redactProperties returns the properties as the information model shows
// them: a property that carries a secret (its name contains "password" or
// "secret", case-insensitively; the MQTT and AMQP transports take the broker
// password from the "password" connection property) keeps its key with a
// null value. The runtime keeps using the real value. Part 14 §9.1.4 leaves
// the content of the properties to the transport.
func redactProperties(props []*ua.KeyValuePair) []*ua.KeyValuePair {
	out := make([]*ua.KeyValuePair, 0, len(props))
	for _, p := range props {
		if p != nil && p.Key != nil && isSecretProperty(p.Key.Name) {
			p = &ua.KeyValuePair{Key: p.Key, Value: ua.MustVariant(nil)}
		}
		out = append(out, p)
	}
	return out
}

func isSecretProperty(name string) bool { return credentials.Key(name) }

func eo(v any) *ua.ExtensionObject {
	if v == nil {
		return ua.NewExtensionObject(nil)
	}
	return ua.NewExtensionObject(v)
}

func publisherIDValue(v *ua.Variant) ValueFunc {
	if v == nil {
		v = ua.MustVariant(nil)
	}
	return static(v)
}

func (m *pubsubModel) prop(c *psComp, parent *Node, name string, dataType uint32, valueRank int32, v any) {
	m.variable(c, parent, id.HasProperty, name, dataType, valueRank, static(v))
}

// status creates the Status object with its State and the Enable and
// Disable methods.
func (m *pubsubModel) status(c *psComp) {
	st := m.object(c, c.obj, id.HasComponent, "Status", 0, id.PubSubStatusType)
	c.status = st
	m.variable(c, st, id.HasComponent, "State", id.PubSubState, -1, m.stateValue(c.id))
	m.serve(c, st, uamethod.PubSubStatusTypeEnable, m.setEnabled(c.id, true))
	m.serve(c, st, uamethod.PubSubStatusTypeDisable, m.setEnabled(c.id, false))
}

// serve gives the Object obj the Method of the contract x, a declaration of
// namespace 0, which changes the configuration (change) with h.
func (m *pubsubModel) serve(c *psComp, obj *Node, x *uamethod.Method, h pubsubHandler) {
	m.serveHandler(c, obj, x, m.change(x.Name, h))
}

// serveHandler gives the Object obj the Method of the contract x, which
// changes it, with the handler h. The registration ends with the component c; nil is the
// PublishSubscribe Object, which stays.
func (m *pubsubModel) serveHandler(c *psComp, obj *Node, x *uamethod.Method, h MethodHandler) {
	mid := x.NodeID(0)
	m.s.addMethodRef(obj, x.ID)
	m.s.registerAuditedModuleMethod(obj.ID(), mid, h, withoutSecretProperties)
	if c != nil {
		c.methods = append(c.methods, [2]*ua.NodeID{obj.ID(), mid})
	}
}

// add creates the representation of a component.
func (m *pubsubModel) add(info pubsub.ComponentInfo) {
	if _, ok := m.comps[info.ID]; ok {
		return
	}
	c := &psComp{id: info.ID, kind: info.Kind}
	var err error
	switch info.Kind {
	case pubsub.KindConnection:
		err = m.addConnectionNodes(c, info)
	case pubsub.KindWriterGroup:
		err = m.addWriterGroupNodes(c, info)
	case pubsub.KindReaderGroup:
		err = m.addReaderGroupNodes(c, info)
	case pubsub.KindDataSetWriter:
		err = m.addWriterNodes(c, info)
	case pubsub.KindDataSetReader:
		err = m.addReaderNodes(c, info)
	case pubsub.KindPublishedDataSet:
		err = m.addPDSNodes(c, info)
	case pubsub.KindPubSub:
		return
	}
	if err != nil {
		m.s.cfg.logger.Debug("pubsub: no node for component", "id", info.ID, "error", err)
		m.drop(c)
		return
	}
	m.comps[c.id] = c
	m.byNode[c.obj.ID().String()] = c.id
	if c.kind == pubsub.KindPublishedDataSet {
		m.linkWriters(c, info.Name)
	}
}

// linkWriters adds the DataSetToWriter references from a published data set
// to the writers of it that were represented before it (see parentOf).
func (m *pubsubModel) linkWriters(pds *psComp, name string) {
	for _, w := range m.comps {
		if w.kind != pubsub.KindDataSetWriter || w.pds != nil {
			continue
		}
		if cfg, err := m.rt.DataSetWriterConfig(w.id); err == nil && cfg.DataSetName == name {
			linkChild(pds.obj, w.obj, id.DataSetToWriter)
			w.pds = pds
		}
	}
}

// parentOf returns the representation of the parent of a component,
// creating it first if needed. The runtime runs its event callbacks after it
// released its lock, so with concurrent changes the event that adds a child
// can be handled before the one that adds its parent.
func (m *pubsubModel) parentOf(info pubsub.ComponentInfo) (*psComp, error) {
	return m.ensure(info.Parent)
}

// ensure returns the representation of component cid, creating it from the
// runtime if its EventAdded has not been handled yet. It fails if the
// component no longer exists.
func (m *pubsubModel) ensure(cid pubsub.ComponentID) (*psComp, error) {
	if p := m.comps[cid]; p != nil {
		return p, nil
	}
	info, err := m.rt.Component(cid)
	if err != nil {
		return nil, fmt.Errorf("component %d: %w", cid, err)
	}
	m.add(info)
	if p := m.comps[cid]; p != nil {
		return p, nil
	}
	return nil, fmt.Errorf("component %d has no node", cid)
}

func (m *pubsubModel) addConnectionNodes(c *psComp, info pubsub.ComponentInfo) error {
	cfg, err := m.rt.ConnectionConfig(info.ID)
	if err != nil {
		return err
	}
	c.parent, c.refType = m.root, id.HasPubSubConnection
	c.obj = m.object(c, m.root, id.HasPubSubConnection, info.Name, m.ns.ID(), id.PubSubConnectionType)
	// A WriterGroup gives the connection the default PublisherId.
	c.publisher = m.variable(c, c.obj, id.HasProperty, "PublisherId", id.BaseDataType, -1, func() *ua.DataValue {
		pub, _ := m.rt.PublisherID(info.ID)
		return publisherIDValue(pub)()
	}).ID()
	m.variable(c, c.obj, id.HasComponent, "TransportProfileUri", id.String, -1, static(cfg.TransportProfileURI))
	m.prop(c, c.obj, "ConnectionProperties", id.KeyValuePair, 1, eos(redactProperties(cfg.ConnectionProperties)))
	addr := m.object(c, c.obj, id.HasComponent, "Address", 0, id.NetworkAddressURLType)
	var url, iface string
	if a, ok := cfg.Address.Value.(*ua.NetworkAddressURLDataType); ok {
		url, iface = a.URL, a.NetworkInterface
	}
	m.variable(c, addr, id.HasComponent, "NetworkInterface", id.String, -1, static(iface))
	m.variable(c, addr, id.HasComponent, "Url", id.String, -1, static(credentials.URL(url)))
	m.status(c)
	m.diagnostics(c)
	cid := info.ID
	m.serve(c, c.obj, uamethod.PubSubConnectionTypeAddWriterGroup, m.addWriterGroup(cid))
	m.serve(c, c.obj, uamethod.PubSubConnectionTypeAddReaderGroup, m.addReaderGroup(cid))
	m.serve(c, c.obj, uamethod.PubSubConnectionTypeRemoveGroup, m.removeGroup(cid))
	return nil
}

func (m *pubsubModel) groupProps(c *psComp, mode ua.MessageSecurityMode, groupID string, sks []*ua.EndpointDescription, maxSize uint32, props []*ua.KeyValuePair) {
	m.prop(c, c.obj, "SecurityMode", id.MessageSecurityMode, -1, int32(mode))
	m.prop(c, c.obj, "SecurityGroupId", id.String, -1, groupID)
	m.prop(c, c.obj, "SecurityKeyServices", id.EndpointDescription, 1, eos(sks))
	m.prop(c, c.obj, "MaxNetworkMessageSize", id.UInt32, -1, maxSize)
	m.prop(c, c.obj, "GroupProperties", id.KeyValuePair, 1, eos(redactProperties(props)))
}

func (m *pubsubModel) addWriterGroupNodes(c *psComp, info pubsub.ComponentInfo) error {
	p, err := m.parentOf(info)
	if err != nil {
		return err
	}
	cfg, err := m.rt.WriterGroupConfig(info.ID)
	if err != nil {
		return err
	}
	c.parent, c.refType = p.obj, id.HasWriterGroup
	c.obj = m.object(c, p.obj, id.HasWriterGroup, info.Name, m.ns.ID(), id.WriterGroupType)
	m.groupProps(c, cfg.SecurityMode, cfg.SecurityGroupID, cfg.SecurityKeyServices, cfg.MaxNetworkMessageSize, cfg.GroupProperties)
	m.prop(c, c.obj, "WriterGroupId", id.UInt16, -1, cfg.WriterGroupID)
	m.prop(c, c.obj, "PublishingInterval", id.Duration, -1, cfg.PublishingInterval)
	m.prop(c, c.obj, "KeepAliveTime", id.Duration, -1, cfg.KeepAliveTime)
	m.prop(c, c.obj, "Priority", id.Byte, -1, cfg.Priority)
	m.prop(c, c.obj, "LocaleIds", id.LocaleID, 1, append([]string{}, cfg.LocaleIDs...))
	m.prop(c, c.obj, "HeaderLayoutUri", id.String, -1, cfg.HeaderLayoutURI)
	switch ms := cfg.MessageSettings.Value.(type) {
	case *ua.UADPWriterGroupMessageDataType:
		o := m.object(c, c.obj, id.HasComponent, "MessageSettings", 0, id.UADPWriterGroupMessageType)
		// It follows the layout of the group (Part 14 §6.3.1.1.2).
		c.version = m.variable(c, o, id.HasProperty, "GroupVersion", id.VersionTime, -1, m.groupVersion(info.ID)).ID()
		m.prop(c, o, "DataSetOrdering", id.DataSetOrderingType, -1, int32(ms.DataSetOrdering))
		m.prop(c, o, "NetworkMessageContentMask", id.UADPNetworkMessageContentMask, -1, uint32(ms.NetworkMessageContentMask))
		m.prop(c, o, "SamplingOffset", id.Duration, -1, ms.SamplingOffset)
		m.prop(c, o, "PublishingOffset", id.Duration, 1, append([]float64{}, ms.PublishingOffset...))
	case *ua.JSONWriterGroupMessageDataType:
		o := m.object(c, c.obj, id.HasComponent, "MessageSettings", 0, id.JSONWriterGroupMessageType)
		m.prop(c, o, "NetworkMessageContentMask", id.JSONNetworkMessageContentMask, -1, uint32(ms.NetworkMessageContentMask))
	}
	m.status(c)
	m.diagnostics(c)
	gid := info.ID
	m.serve(c, c.obj, uamethod.WriterGroupTypeAddDataSetWriter, m.addWriter(gid))
	m.serve(c, c.obj, uamethod.WriterGroupTypeRemoveDataSetWriter, m.removeWriter(gid))
	return nil
}

func (m *pubsubModel) addReaderGroupNodes(c *psComp, info pubsub.ComponentInfo) error {
	p, err := m.parentOf(info)
	if err != nil {
		return err
	}
	cfg, err := m.rt.ReaderGroupConfig(info.ID)
	if err != nil {
		return err
	}
	c.parent, c.refType = p.obj, id.HasReaderGroup
	c.obj = m.object(c, p.obj, id.HasReaderGroup, info.Name, m.ns.ID(), id.ReaderGroupType)
	m.groupProps(c, cfg.SecurityMode, cfg.SecurityGroupID, cfg.SecurityKeyServices, cfg.MaxNetworkMessageSize, cfg.GroupProperties)
	m.status(c)
	m.diagnostics(c)
	gid := info.ID
	m.serve(c, c.obj, uamethod.ReaderGroupTypeAddDataSetReader, m.addReader(gid))
	m.serve(c, c.obj, uamethod.ReaderGroupTypeRemoveDataSetReader, m.removeReader(gid))
	return nil
}

func (m *pubsubModel) addWriterNodes(c *psComp, info pubsub.ComponentInfo) error {
	p, err := m.parentOf(info)
	if err != nil {
		return err
	}
	cfg, err := m.rt.DataSetWriterConfig(info.ID)
	if err != nil {
		return err
	}
	c.parent, c.refType = p.obj, id.HasDataSetWriter
	c.obj = m.object(c, p.obj, id.HasDataSetWriter, info.Name, m.ns.ID(), id.DataSetWriterType)
	m.prop(c, c.obj, "DataSetWriterId", id.UInt16, -1, cfg.DataSetWriterID)
	m.prop(c, c.obj, "DataSetFieldContentMask", id.DataSetFieldContentMask, -1, uint32(cfg.DataSetFieldContentMask))
	m.prop(c, c.obj, "KeyFrameCount", id.UInt32, -1, cfg.KeyFrameCount)
	m.prop(c, c.obj, "DataSetWriterProperties", id.KeyValuePair, 1, eos(redactProperties(cfg.DataSetWriterProperties)))
	m.status(c)
	m.diagnostics(c)
	if cfg.DataSetName != "" {
		if pid, ok := m.rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, cfg.DataSetName); ok {
			if pds, err := m.ensure(pid); err == nil {
				linkChild(pds.obj, c.obj, id.DataSetToWriter)
				c.pds = pds
			}
		}
	}
	return nil
}

func (m *pubsubModel) addReaderNodes(c *psComp, info pubsub.ComponentInfo) error {
	p, err := m.parentOf(info)
	if err != nil {
		return err
	}
	cfg, err := m.rt.DataSetReaderConfig(info.ID)
	if err != nil {
		return err
	}
	rid := info.ID
	c.parent, c.refType = p.obj, id.HasDataSetReader
	c.obj = m.object(c, p.obj, id.HasDataSetReader, info.Name, m.ns.ID(), id.DataSetReaderType)
	m.variable(c, c.obj, id.HasProperty, "PublisherId", id.BaseDataType, -1, publisherIDValue(cfg.PublisherID))
	m.prop(c, c.obj, "WriterGroupId", id.UInt16, -1, cfg.WriterGroupID)
	m.prop(c, c.obj, "DataSetWriterId", id.UInt16, -1, cfg.DataSetWriterID)
	m.variable(c, c.obj, id.HasProperty, "DataSetMetaData", id.DataSetMetaDataType, -1, func() *ua.DataValue {
		cfg, err := m.rt.DataSetReaderConfig(rid)
		if err != nil {
			return badValue(ua.StatusBadNodeIDUnknown)
		}
		return DataValueFromValue(eo(cfg.DataSetMetaData))
	})
	m.prop(c, c.obj, "DataSetFieldContentMask", id.DataSetFieldContentMask, -1, uint32(cfg.DataSetFieldContentMask))
	m.prop(c, c.obj, "MessageReceiveTimeout", id.Duration, -1, cfg.MessageReceiveTimeout)
	m.prop(c, c.obj, "KeyFrameCount", id.UInt32, -1, cfg.KeyFrameCount)
	m.prop(c, c.obj, "HeaderLayoutUri", id.String, -1, cfg.HeaderLayoutURI)
	m.prop(c, c.obj, "SecurityMode", id.MessageSecurityMode, -1, int32(cfg.SecurityMode))
	m.prop(c, c.obj, "SecurityGroupId", id.String, -1, cfg.SecurityGroupID)
	m.prop(c, c.obj, "SecurityKeyServices", id.EndpointDescription, 1, eos(cfg.SecurityKeyServices))
	m.prop(c, c.obj, "DataSetReaderProperties", id.KeyValuePair, 1, eos(redactProperties(cfg.DataSetReaderProperties)))
	m.status(c)
	m.diagnostics(c)
	switch sds := cfg.SubscribedDataSet.Value.(type) {
	case *ua.TargetVariablesDataType:
		c.sds = m.object(c, c.obj, id.HasComponent, "SubscribedDataSet", 0, id.TargetVariablesType)
		m.prop(c, c.sds, "TargetVariables", id.FieldTargetDataType, 1, eos(sds.TargetVariables))
	case *ua.SubscribedDataSetMirrorDataType:
		c.sds = m.object(c, c.obj, id.HasComponent, "SubscribedDataSet", 0, id.SubscribedDataSetMirrorType)
	default:
		c.sds = m.object(c, c.obj, id.HasComponent, "SubscribedDataSet", 0, id.SubscribedDataSetType)
	}
	return nil
}

func (m *pubsubModel) addPDSNodes(c *psComp, info pubsub.ComponentInfo) error {
	cfg, err := m.rt.PublishedDataSetConfig(info.ID)
	if err != nil {
		return err
	}
	c.parent, c.refType = m.pdsDir, id.HasComponent
	md := cfg.DataSetMetaData
	switch src := cfg.DataSetSource.Value.(type) {
	case *ua.PublishedEventsDataType:
		c.obj = m.object(c, m.pdsDir, id.HasComponent, info.Name, m.ns.ID(), id.PublishedEventsType)
		m.prop(c, c.obj, "EventNotifier", id.NodeID, -1, src.EventNotifier)
		m.prop(c, c.obj, "SelectedFields", id.SimpleAttributeOperand, 1, eos(src.SelectedFields))
		if src.Filter != nil {
			m.prop(c, c.obj, "Filter", id.ContentFilter, -1, eo(src.Filter))
		}
	case *ua.PublishedActionDataType, *ua.PublishedActionMethodDataType:
		// The nodeset has no PublishedActionType (Part 14 v1.05):
		// a PublishedAction shows as a PublishedDataSet.
		c.obj = m.object(c, m.pdsDir, id.HasComponent, info.Name, m.ns.ID(), id.PublishedDataSetType)
	default:
		c.obj = m.object(c, m.pdsDir, id.HasComponent, info.Name, m.ns.ID(), id.PublishedDataItemsType)
		var items []*ua.PublishedVariableDataType
		if di, ok := src.(*ua.PublishedDataItemsDataType); ok {
			items = di.PublishedData
		}
		m.prop(c, c.obj, "PublishedData", id.PublishedVariableDataType, 1, eos(items))
	}
	m.prop(c, c.obj, "ConfigurationVersion", id.ConfigurationVersionDataType, -1, eo(md.ConfigurationVersion))
	m.variable(c, c.obj, id.HasProperty, "DataSetMetaData", id.DataSetMetaDataType, -1, m.publishedMetaData(info.ID))
	return nil
}

// publishedMetaData is the value of the DataSetMetaData of a PublishedDataSet:
// the runtime fills its Namespaces when it starts.
func (m *pubsubModel) publishedMetaData(pds pubsub.ComponentID) ValueFunc {
	return func() *ua.DataValue {
		cfg, err := m.rt.PublishedDataSetConfig(pds)
		if err != nil {
			return badValue(ua.StatusBadNodeIDUnknown)
		}
		return DataValueFromValue(eo(cfg.DataSetMetaData))
	}
}

// remove deletes the representation of a component.
func (m *pubsubModel) remove(cid pubsub.ComponentID) {
	c := m.comps[cid]
	if c == nil {
		return
	}
	delete(m.comps, cid)
	delete(m.byNode, c.obj.ID().String())
	if c.parent != nil {
		c.parent.RemoveRef(ua.NewExpandedNodeID(c.obj.ID(), "", 0), ua.NewNumericNodeID(0, c.refType), true)
	}
	if c.pds != nil {
		c.pds.obj.RemoveRef(ua.NewExpandedNodeID(c.obj.ID(), "", 0), ua.NewNumericNodeID(0, id.DataSetToWriter), true)
	}
	m.drop(c)
	m.s.notifyLater(c.obj.ID())
}

// drop deletes the nodes of a component and its method registrations.
func (m *pubsubModel) drop(c *psComp) {
	for _, mm := range c.methods {
		m.s.unregisterMethod(mm[0], mm[1])
	}
	for _, n := range c.nodes {
		_ = m.ns.DeleteNode(n)
	}
	if c.parent != nil && c.obj != nil {
		c.parent.RemoveRef(ua.NewExpandedNodeID(c.obj.ID(), "", 0), ua.NewNumericNodeID(0, c.refType), true)
	}
}

// writeMirror mirrors a received DataSet below the SubscribedDataSet object
// of its reader.
func (s *Server) writeMirror(mw *pubsub.MirrorWrite) error {
	writes, err := s.mirrorNodes(mw)
	if err != nil {
		return err
	}
	for _, w := range writes {
		dv := *w.dv
		w.n.mu.Lock()
		w.n.setValueFuncLocked(func() *ua.DataValue { return &dv }, w.n.appVal)
		w.n.mu.Unlock()
		s.notifyLater(w.n.ID())
	}
	return nil
}

// mirrorWrite is the new value of a Variable of a mirror.
type mirrorWrite struct {
	n  *Node
	dv *ua.DataValue
}

// mirrorNodes makes the nodes of the mirror of mw and returns the values to
// write to them. s.ps.mu is released with defer: the nodes that are added
// report model changes, whose events reach application code.
func (s *Server) mirrorNodes(mw *pubsub.MirrorWrite) ([]mirrorWrite, error) {
	s.ps.mu.Lock()
	defer s.ps.mu.Unlock()
	m := s.ps.model
	if m == nil {
		return nil, errors.New("server: pubsub: no information model")
	}
	c := m.comps[mw.Reader]
	if c == nil || c.sds == nil {
		return nil, fmt.Errorf("server: pubsub: reader %d has no SubscribedDataSet node", mw.Reader)
	}
	if c.mirror == nil {
		if c.mirror = m.madeChild(c, c.sds, mw.Mirror.ParentNodeName); c.mirror == nil {
			c.mirror = m.object(c, c.sds, id.HasComponent, mw.Mirror.ParentNodeName, m.ns.ID(), id.BaseObjectType)
		}
		c.mvars = map[string]*Node{}
	}
	if c.mirrored != mw.MetaData || len(c.mvars) > maxMirrorVariables {
		m.pruneMirror(c, mw)
		c.mirrored = mw.MetaData
	}
	var writes []mirrorWrite
	for _, i := range mw.Changed {
		if i < 0 || i >= len(mw.Fields) || mw.Fields[i].Value == nil {
			continue
		}
		f := mw.Fields[i]
		name := mirrorName(f.Name, i)
		n := c.mvars[name]
		if n == nil {
			n = m.madeChild(c, c.mirror, name)
		}
		if n == nil {
			dt, vr := uint32(id.BaseDataType), int32(-1)
			if mw.MetaData != nil && i < len(mw.MetaData.Fields) && mw.MetaData.Fields[i].DataType != nil {
				dt, vr = mw.MetaData.Fields[i].DataType.IntID(), mw.MetaData.Fields[i].ValueRank
			}
			n = m.variableNS(c, c.mirror, id.HasComponent, m.ns.ID(), name, dt, vr, nil)
			c.mvars[name] = n
		}
		writes = append(writes, mirrorWrite{n, f.Value})
	}
	return writes, nil
}

// mirrorName is the name of the Variable of the i-th field of a mirrored DataSet.
func mirrorName(field string, i int) string {
	if field == "" {
		return fmt.Sprintf("Field%d", i)
	}
	return field
}

// pruneMirror deletes the Variables of the mirror of c for fields that mw does
// not have, neither in its DataSetMetaData nor in its DataSet.
func (m *pubsubModel) pruneMirror(c *psComp, mw *pubsub.MirrorWrite) {
	keep := make(map[string]bool, len(mw.Fields))
	for i, f := range mw.Fields {
		keep[mirrorName(f.Name, i)] = true
	}
	if mw.MetaData != nil {
		for i, f := range mw.MetaData.Fields {
			keep[mirrorName(f.Name, i)] = true
		}
	}
	gone := map[string]bool{}
	for name, n := range c.mvars {
		if !keep[name] {
			gone[n.ID().String()] = true
			delete(c.mvars, name)
		}
	}
	if len(gone) == 0 {
		return
	}
	c.mirror.removeRefsTo(gone)
	// The last one first: it is among the last of the namespace.
	for _, nid := range slices.Backward(c.nodes) {
		if gone[nid.String()] {
			_ = m.ns.DeleteNode(nid)
		}
	}
	c.nodes = slices.DeleteFunc(c.nodes, func(nid *ua.NodeID) bool { return gone[nid.String()] })
}

// pubsubHandler is the body of a configuration Method of the Object obj.
type pubsubHandler = func(ctx context.Context, obj *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// method wraps a configuration method: authorisation, then the call.
func (m *pubsubModel) method(name string, f pubsubHandler) MethodHandler {
	return m.sessionOnly(func(ctx context.Context, obj *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if a := m.s.cfg.pubsubAuth; a != nil {
			caller, _ := callerOf(ctx)
			if sc := authorizedBy(ctx, name, decided(a(ctx, caller.clone(), name))); sc != ua.StatusOK {
				return nil, sc
			}
		}
		if sc := credentialsMayCome(ctx, args); sc != ua.StatusOK {
			return nil, sc
		}
		return f(ctx, obj, args)
	})
}

// credentialsMayCome refuses arguments with a credential, such as the password of a
// broker (credentials.In), on a channel that is not encrypted: "The operation is not
// permitted over the current secure channel". It is a policy of this library, as is
// that of the PubSubConfiguration file (encryptedOnly): Part 14 does not ask for it, but
// the Methods without one, whose clauses leave the channel open, work on any.
func credentialsMayCome(ctx context.Context, args []*ua.Variant) ua.StatusCode {
	if !credentials.In(args) {
		return ua.StatusOK
	}
	return requireEncryption(ctx, sksCaller(ctx))
}

// sessionOnly wraps a configuration method without the authorisation of the
// application: Close, which releases a handle of the Session itself. A call
// without a Session, such as that of a PubSub Action, has no rights to what it
// configures.
func (m *pubsubModel) sessionOnly(f pubsubHandler) MethodHandler {
	return func(ctx context.Context, obj, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if caller, ok := callerOf(ctx); !ok || caller.SessionID == nil {
			return nil, ua.StatusBadUserAccessDenied
		}
		return f(ctx, obj, args)
	}
}

// change wraps a configuration method that changes the configuration: as
// method, and the call holds the PubSub transaction, so that it does not
// fall between what a CloseAndUpdate (Part 14 §9.1.3.7.6) reads and
// what it applies (§9.1.2: the mechanisms coordinate access).
func (m *pubsubModel) change(name string, f pubsubHandler) MethodHandler {
	return m.method(name, func(ctx context.Context, obj *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if sc := m.s.beginPubSubCall(ctx); sc != ua.StatusOK {
			return nil, sc
		}
		defer m.s.ps.txn.end()
		if err := m.s.checkPubSubVersion(lastPubSubVersion); err != nil {
			return nil, statusOf(err)
		}
		defer m.s.beginPubSubChange()()
		h := m.s.pubsubHook()
		before, ids := m.rt.Configuration(), m.s.restorerSnapshot(h)
		out, sc := f(ctx, obj, args)
		if err := m.s.pubsubChanged(h, &PubSubChange{Context: ctx, Before: before, ids: ids}); err != nil {
			return nil, statusOf(err)
		}
		return out, sc
	})
}

// setEnabled is Enable (on) or Disable of the component cid (OPC 10000-14
// §9.1.10.2, §9.1.10.3).
func (m *pubsubModel) setEnabled(cid pubsub.ComponentID, on bool) pubsubHandler {
	return func(context.Context, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if on {
			return nil, statusOf(m.rt.Enable(cid))
		}
		return nil, statusOf(m.rt.Disable(cid))
	}
}

// statusOf maps a runtime error to the status of a method call.
func statusOf(err error) ua.StatusCode {
	sc := pubsub.StatusCodeOf(err)
	if sc == ua.StatusBadNotFound {
		return ua.StatusBadNodeIDUnknown
	}
	return sc
}

// contractInput is the Input type T of a generated Method contract.
type contractInput[T any] interface {
	*T
	methodargs.Input
}

// unpackArguments returns the input arguments of a call of m as the Input of
// its generated contract, with the checks of methodargs.Unpack.
func unpackArguments[T any, P contractInput[T]](ctx context.Context, m *uamethod.Method, args []*ua.Variant, defaults ...string) (P, ua.StatusCode) {
	in := P(new(T))
	if sc := methodargs.Unpack(ctx, m, args, in, defaults...); sc != ua.StatusOK {
		return nil, sc
	}
	return in, ua.StatusOK
}

// nodeOf returns the NodeId of the Object of a component, nil (the null
// NodeId of an output) if it has none any more.
func (m *pubsubModel) nodeOf(cid pubsub.ComponentID) *ua.NodeID {
	m.s.ps.mu.Lock()
	defer m.s.ps.mu.Unlock()
	if c := m.comps[cid]; c != nil {
		return c.obj.ID()
	}
	return nil
}

func (m *pubsubModel) componentOf(n *ua.NodeID) (pubsub.ComponentInfo, bool) {
	m.s.ps.mu.Lock()
	cid, ok := m.byNode[n.String()]
	m.s.ps.mu.Unlock()
	if !ok {
		return pubsub.ComponentInfo{}, false
	}
	info, err := m.rt.Component(cid)
	return info, err == nil
}

// refusedNode is the result of a Method that removes a component of the
// given kind, for the NodeId of no such component of its Object:
// Bad_NodeIdInvalid for one that "is not a NodeId of" a component of the
// kind, Bad_NodeIdUnknown for one that "is unknown" (OPC 10000-14
// §9.1.4.5.6, §9.1.6.5, §9.1.6.11), or of a component of another Object.
func (m *pubsubModel) refusedNode(n *ua.NodeID, kind pubsub.ComponentKind) ua.StatusCode {
	m.s.ps.mu.Lock()
	defer m.s.ps.mu.Unlock()
	if c := m.comps[m.byNode[n.String()]]; c != nil && c.kind == kind {
		return ua.StatusBadNodeIDUnknown
	}
	if m.s.Node(n) != nil {
		return ua.StatusBadNodeIDInvalid
	}
	return ua.StatusBadNodeIDUnknown
}

// addConnection is AddConnection (OPC 10000-14 §9.1.3.4).
func (m *pubsubModel) addConnection(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, st := unpackArguments[uamethod.PublishSubscribeTypeAddConnectionInput](ctx, uamethod.PublishSubscribeTypeAddConnection, args)
	if st != ua.StatusOK {
		return nil, st
	}
	if st := m.checkConnectionTargets(ctx, in.Configuration); st != ua.StatusOK {
		return nil, st
	}
	if st := m.checkGroupWriters(ctx, in.Configuration.WriterGroups...); st != ua.StatusOK {
		return nil, st
	}
	if st := m.checkReserved(ctx, in.Configuration.Name, in.Configuration.WriterGroups...); st != ua.StatusOK {
		return nil, st
	}
	cid, err := m.rt.AddConnection(in.Configuration)
	if err != nil {
		return nil, m.refused("AddConnection", err)
	}
	out := uamethod.PublishSubscribeTypeAddConnectionOutput{ConnectionID: m.nodeOf(cid)}
	return out.Pack(), ua.StatusOK
}

// removeConnection is RemoveConnection (OPC 10000-14 §9.1.3.5).
func (m *pubsubModel) removeConnection(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, st := unpackArguments[uamethod.PublishSubscribeTypeRemoveConnectionInput](ctx, uamethod.PublishSubscribeTypeRemoveConnection, args)
	if st != ua.StatusOK {
		return nil, st
	}
	info, ok := m.componentOf(in.ConnectionID)
	if !ok || info.Kind != pubsub.KindConnection {
		return nil, ua.StatusBadNodeIDUnknown
	}
	return nil, statusOf(m.rt.RemoveConnection(info.ID))
}

// addWriterGroup is AddWriterGroup (OPC 10000-14 §9.1.5.3).
func (m *pubsubModel) addWriterGroup(conn pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.PubSubConnectionTypeAddWriterGroupInput](ctx, uamethod.PubSubConnectionTypeAddWriterGroup, args)
		if st != ua.StatusOK {
			return nil, st
		}
		if st := m.checkGroupWriters(ctx, in.Configuration); st != ua.StatusOK {
			return nil, st
		}
		info, _ := m.rt.Component(conn)
		if st := m.checkReserved(ctx, info.Name, in.Configuration); st != ua.StatusOK {
			return nil, st
		}
		cid, err := m.rt.AddWriterGroup(conn, in.Configuration)
		if err != nil {
			return nil, m.refused("AddWriterGroup", err)
		}
		out := uamethod.PubSubConnectionTypeAddWriterGroupOutput{GroupID: m.nodeOf(cid)}
		return out.Pack(), ua.StatusOK
	}
}

// addReaderGroup is AddReaderGroup (OPC 10000-14 §9.1.5.4).
func (m *pubsubModel) addReaderGroup(conn pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.PubSubConnectionTypeAddReaderGroupInput](ctx, uamethod.PubSubConnectionTypeAddReaderGroup, args)
		if st != ua.StatusOK {
			return nil, st
		}
		if st := m.checkGroupTargets(ctx, in.Configuration); st != ua.StatusOK {
			return nil, st
		}
		cid, err := m.rt.AddReaderGroup(conn, in.Configuration)
		if err != nil {
			return nil, statusOf(err)
		}
		out := uamethod.PubSubConnectionTypeAddReaderGroupOutput{GroupID: m.nodeOf(cid)}
		return out.Pack(), ua.StatusOK
	}
}

// removeGroup is RemoveGroup (OPC 10000-14 §9.1.5.5).
func (m *pubsubModel) removeGroup(conn pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.PubSubConnectionTypeRemoveGroupInput](ctx, uamethod.PubSubConnectionTypeRemoveGroup, args)
		if st != ua.StatusOK {
			return nil, st
		}
		info, ok := m.componentOf(in.GroupID)
		if !ok || info.Parent != conn || (info.Kind != pubsub.KindWriterGroup && info.Kind != pubsub.KindReaderGroup) {
			return nil, ua.StatusBadNodeIDUnknown
		}
		return nil, statusOf(m.rt.RemoveGroup(info.ID))
	}
}

// addWriter is AddDataSetWriter (OPC 10000-14 §9.1.6.4).
func (m *pubsubModel) addWriter(group pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.WriterGroupTypeAddDataSetWriterInput](ctx, uamethod.WriterGroupTypeAddDataSetWriter, args)
		if st != ua.StatusOK {
			return nil, st
		}
		info, _ := m.rt.Component(group)
		conn, _ := m.rt.Component(info.Parent)
		g := &ua.WriterGroupDataType{Name: info.Name, DataSetWriters: []*ua.DataSetWriterDataType{in.Configuration}}
		if st := m.checkGroupWriters(ctx, g); st != ua.StatusOK {
			return nil, st
		}
		if st := m.checkReserved(ctx, conn.Name, g); st != ua.StatusOK {
			return nil, st
		}
		cid, err := m.rt.AddDataSetWriter(group, in.Configuration)
		if err != nil {
			return nil, m.refused("AddDataSetWriter", err)
		}
		out := uamethod.WriterGroupTypeAddDataSetWriterOutput{DataSetWriterNodeID: m.nodeOf(cid)}
		return out.Pack(), ua.StatusOK
	}
}

// removeWriter is RemoveDataSetWriter (OPC 10000-14 §9.1.6.5).
func (m *pubsubModel) removeWriter(group pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.WriterGroupTypeRemoveDataSetWriterInput](ctx, uamethod.WriterGroupTypeRemoveDataSetWriter, args)
		if st != ua.StatusOK {
			return nil, st
		}
		info, ok := m.componentOf(in.DataSetWriterNodeID)
		if !ok || info.Parent != group || info.Kind != pubsub.KindDataSetWriter {
			return nil, m.refusedNode(in.DataSetWriterNodeID, pubsub.KindDataSetWriter)
		}
		return nil, statusOf(m.rt.RemoveDataSetWriter(info.ID))
	}
}

// addReader is AddDataSetReader (OPC 10000-14 §9.1.6.10).
func (m *pubsubModel) addReader(group pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.ReaderGroupTypeAddDataSetReaderInput](ctx, uamethod.ReaderGroupTypeAddDataSetReader, args)
		if st != ua.StatusOK {
			return nil, st
		}
		if st := m.checkReaderTargets(ctx, in.Configuration); st != ua.StatusOK {
			return nil, st
		}
		cid, err := m.rt.AddDataSetReader(group, in.Configuration)
		if err != nil {
			return nil, statusOf(err)
		}
		out := uamethod.ReaderGroupTypeAddDataSetReaderOutput{DataSetReaderNodeID: m.nodeOf(cid)}
		return out.Pack(), ua.StatusOK
	}
}

// removeReader is RemoveDataSetReader (OPC 10000-14 §9.1.6.11).
func (m *pubsubModel) removeReader(group pubsub.ComponentID) pubsubHandler {
	return func(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, st := unpackArguments[uamethod.ReaderGroupTypeRemoveDataSetReaderInput](ctx, uamethod.ReaderGroupTypeRemoveDataSetReader, args)
		if st != ua.StatusOK {
			return nil, st
		}
		info, ok := m.componentOf(in.DataSetReaderNodeID)
		if !ok || info.Parent != group || info.Kind != pubsub.KindDataSetReader {
			return nil, m.refusedNode(in.DataSetReaderNodeID, pubsub.KindDataSetReader)
		}
		return nil, statusOf(m.rt.RemoveDataSetReader(info.ID))
	}
}

// publishedVariables checks the variables to publish: those that exist and
// the calling session may read get Good, the others Bad_NodeIdUnknown or the
// status of the refusal.
func (m *pubsubModel) publishedVariables(ctx context.Context, vars []*ua.PublishedVariableDataType) []ua.StatusCode {
	results := make([]ua.StatusCode, len(vars))
	for i, v := range vars {
		if v.AttributeID == 0 {
			v.AttributeID = ua.AttributeIDValue
		}
		if v.PublishedVariable == nil || m.s.Node(v.PublishedVariable) == nil {
			results[i] = ua.StatusBadNodeIDUnknown
			continue
		}
		results[i] = m.checkPublishedRead(ctx, v)
	}
	return results
}

// addPublishedDataItems is AddPublishedDataItems (OPC 10000-14 §9.1.4.5.2):
// the size of FieldNameAliases and of FieldFlags "shall match the
// VariablesToAdd"; empty FieldFlags are none.
func (m *pubsubModel) addPublishedDataItems(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, st := unpackArguments[uamethod.DataSetFolderTypeAddPublishedDataItemsInput](ctx, uamethod.DataSetFolderTypeAddPublishedDataItems, args)
	if st != ua.StatusOK {
		return nil, st
	}
	name, aliases, flags, vars := in.Name, in.FieldNameAliases, in.FieldFlags, in.VariablesToAdd
	sizes := make([]ua.StatusCode, len(args))
	if len(aliases) != len(vars) {
		sizes[1] = ua.StatusBadOutOfRange
	}
	if len(flags) != 0 && len(flags) != len(vars) {
		sizes[2] = ua.StatusBadOutOfRange
	}
	if slices.ContainsFunc(sizes, isBad) {
		return nil, InvalidArguments(ctx, sizes)
	}
	results := m.publishedVariables(ctx, vars)
	ds := serverDataSource{m.s}
	md := &ua.DataSetMetaDataType{Name: name, Description: &ua.LocalizedText{}}
	items := &ua.PublishedDataItemsDataType{}
	for i, v := range vars {
		if results[i] != ua.StatusOK {
			continue
		}
		f := ds.FieldMetaData(v)
		if f == nil {
			f = &ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDVariant), DataType: ua.NewNumericNodeID(0, id.BaseDataType), ValueRank: -1}
		}
		if aliases[i] != "" {
			f.Name = aliases[i]
		}
		if len(flags) > 0 {
			f.FieldFlags = ua.DataSetFieldFlags(flags[i])
		}
		md.Fields = append(md.Fields, f)
		items.PublishedData = append(items.PublishedData, v)
	}
	cid, err := m.rt.AddPublishedDataSet(&ua.PublishedDataSetDataType{Name: name, DataSetMetaData: md, DataSetSource: ua.NewExtensionObject(items)})
	if err != nil {
		return nil, statusOf(err)
	}
	cfg, err := m.rt.PublishedDataSetConfig(cid)
	if err != nil {
		return nil, statusOf(err)
	}
	out := uamethod.DataSetFolderTypeAddPublishedDataItemsOutput{
		DataSetNodeID:        m.nodeOf(cid),
		ConfigurationVersion: cfg.DataSetMetaData.ConfigurationVersion,
		AddResults:           results,
	}
	return out.Pack(), ua.StatusOK
}

// addPublishedDataItemsTemplate is AddPublishedDataItemsTemplate (OPC
// 10000-14 §9.1.4.5.4): VariablesToAdd "shall match the size of the fields
// array in the DataSetMetaData".
func (m *pubsubModel) addPublishedDataItemsTemplate(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, st := unpackArguments[uamethod.DataSetFolderTypeAddPublishedDataItemsTemplateInput](ctx, uamethod.DataSetFolderTypeAddPublishedDataItemsTemplate, args)
	if st != ua.StatusOK {
		return nil, st
	}
	name, md, vars := in.Name, in.DataSetMetaData, in.VariablesToAdd
	if len(md.Fields) != len(vars) {
		return nil, InvalidArguments(ctx, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusBadOutOfRange})
	}
	results := m.publishedVariables(ctx, vars)
	// The template publishes every variable, so one the session may not
	// read refuses the call.
	for _, st := range results {
		if st != ua.StatusOK && st != ua.StatusBadNodeIDUnknown {
			return nil, st
		}
	}
	cid, err := m.rt.AddPublishedDataSet(&ua.PublishedDataSetDataType{
		Name: name, DataSetMetaData: md,
		DataSetSource: ua.NewExtensionObject(&ua.PublishedDataItemsDataType{PublishedData: vars}),
	})
	if err != nil {
		return nil, statusOf(err)
	}
	out := uamethod.DataSetFolderTypeAddPublishedDataItemsTemplateOutput{DataSetNodeID: m.nodeOf(cid), AddResults: results}
	return out.Pack(), ua.StatusOK
}

// removePublishedDataSet is RemovePublishedDataSet (OPC 10000-14 §9.1.4.5.6).
func (m *pubsubModel) removePublishedDataSet(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, st := unpackArguments[uamethod.DataSetFolderTypeRemovePublishedDataSetInput](ctx, uamethod.DataSetFolderTypeRemovePublishedDataSet, args)
	if st != ua.StatusOK {
		return nil, st
	}
	info, ok := m.componentOf(in.DataSetNodeID)
	if !ok || info.Kind != pubsub.KindPublishedDataSet {
		return nil, m.refusedNode(in.DataSetNodeID, pubsub.KindPublishedDataSet)
	}
	return nil, statusOf(m.rt.RemovePublishedDataSet(info.ID))
}

// supportedTransportProfiles lists the transport profiles of the
// PublishSubscribe object: Ethernet only on an OS where the transport works.
func supportedTransportProfiles() []string {
	profiles := []string{transport.ProfileUDPUADP, transport.ProfileMQTTUADP, transport.ProfileMQTTJSON,
		transport.ProfileAMQPUADP, transport.ProfileAMQPJSON}
	if eth.Supported {
		profiles = append(profiles, transport.ProfileEthUADP)
	}
	return profiles
}
