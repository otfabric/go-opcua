// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"fmt"
	"math"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/internal/nodeids"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// The actual communication configuration of an endpoint an establish would
// adopt (design docs/design/uafx-persistent-connections.md §6.6, decision
// C3-D6: "its actual configuration matches ... its communication links").
// The names of its DataSetReader and DataSetWriter prove nothing: another
// configuration mechanism (Part 14 §9.1) may have changed what they
// publish or subscribe to. What the AutomationComponent shows of them in
// its PublishSubscribe Object (Part 14 §9.1.4 to §9.1.8) is compared with
// what the run would configure:
//
//   - the DataSetWriter (DataSetWriterId, DataSetFieldContentMask,
//     KeyFrameCount, DataSetWriterProperties), its WriterGroup (WriterGroupId, PublishingInterval,
//     KeepAliveTime, Priority, HeaderLayoutUri, SecurityMode,
//     SecurityGroupId, SecurityKeyServices, GroupProperties, LocaleIds), its
//     PubSubConnection (PublisherId, TransportProfileUri, Address Url,
//     ConnectionProperties) and the PublishedData of the
//     PublishedDataSet that feeds it (DataSetToWriter);
//   - the DataSetReader (PublisherId, WriterGroupId, DataSetWriterId,
//     DataSetFieldContentMask, MessageReceiveTimeout, KeyFrameCount,
//     HeaderLayoutUri, SecurityMode, SecurityGroupId, SecurityKeyServices,
//     DataSetReaderProperties), the TargetVariables of its SubscribedDataSet, the GroupProperties
//     of its ReaderGroup and its PubSubConnection (TransportProfileUri, Address Url,
//     ConnectionProperties).
//
// Identifiers the configuration leaves to be allocated (a WriterGroupId or
// DataSetWriterId of 0, a null PublisherId; §6.2.4.3.4 ReserveCommunicationIds,
// §6.16.3) are not compared with the configuration: the publisher's are
// whatever the AC holds, and a subscriber's must be those of the publisher
// of its flow when the run adopts that publisher too (adoptFlows), or 0 and
// null like the configuration when its publisher is not of the set. The
// enablement is not compared: the action decides it (§6.7.5.3). Library
// interpretation: the PublishedDataSet is compared by its PublishedData, not
// its name, which a run may change when it reuses one (reuseDataSets).

// commActual is the communication configuration of an endpoint as its
// AutomationComponent shows it.
type commActual struct {
	// writer, group and wconn are the Properties of the DataSetWriter, its
	// WriterGroup and its PubSubConnection, by BrowseName; published the
	// PublishedData of its PublishedDataSet.
	writer, group, wconn map[string]*ua.Variant
	published            []*ua.PublishedVariableDataType
	// reader and rconn are those of the DataSetReader and its
	// PubSubConnection; targets the TargetVariables of its
	// SubscribedDataSet.
	reader, rgroup, rconn map[string]*ua.Variant
	targets               []*ua.FieldTargetDataType
}

// Properties read from each element (Part 14 §9.1.4 to §9.1.8).
var (
	connProps  = []string{"PublisherId", "TransportProfileUri", "Address/Url", "Address/NetworkInterface", "ConnectionProperties"}
	groupProps = []string{
		"WriterGroupId", "PublishingInterval", "KeepAliveTime", "Priority", "HeaderLayoutUri", "SecurityMode", "SecurityGroupId",
		"MaxNetworkMessageSize", "MessageSettings/GroupVersion", "MessageSettings/DataSetOrdering",
		"MessageSettings/NetworkMessageContentMask", "MessageSettings/SamplingOffset",
		"SecurityKeyServices", "GroupProperties", "LocaleIds",
	}
	rgroupProps = []string{"SecurityMode", "SecurityGroupId", "MaxNetworkMessageSize", "SecurityKeyServices", "GroupProperties"}
	writerProps = []string{"DataSetWriterId", "DataSetFieldContentMask", "KeyFrameCount", "DataSetWriterProperties"}
	readerProps = []string{
		"PublisherId", "WriterGroupId", "DataSetWriterId", "DataSetFieldContentMask", "MessageReceiveTimeout",
		"KeyFrameCount", "HeaderLayoutUri", "SecurityMode", "SecurityGroupId", "DataSetMetaData",
		"SecurityKeyServices", "DataSetReaderProperties",
	}
	// optionalProps are left out of what is read when the AC does not have
	// them (Part 14 §9.1.6.2 Table 275, §9.1.8.2 Table 291).
	optionalProps = map[string]bool{"SecurityKeyServices": true}
)

// readComm reads the communication configuration of the endpoint whose
// actual is act, on the server of t.
func readComm(ctx context.Context, t *target, act *actual) (*commActual, error) {
	c := &commActual{}
	var err error
	if act.writer != nil {
		if c.writer, err = readProps(ctx, t, act.writer, writerProps); err != nil {
			return nil, err
		}
		g, err := parentOf(ctx, t, act.writer, id.HasDataSetWriter)
		if err != nil {
			return nil, err
		}
		if c.group, err = readProps(ctx, t, g, groupProps); err != nil {
			return nil, err
		}
		conn, err := parentOf(ctx, t, g, id.HasWriterGroup)
		if err != nil {
			return nil, err
		}
		if c.wconn, err = readProps(ctx, t, conn, connProps); err != nil {
			return nil, err
		}
		pds, err := parentOf(ctx, t, act.writer, id.DataSetToWriter)
		if err != nil {
			return nil, err
		}
		pd, err := readProps(ctx, t, pds, []string{"PublishedData"})
		if err != nil {
			return nil, err
		}
		if eos, ok := valueOf(pd["PublishedData"]).([]*ua.ExtensionObject); ok {
			for _, eo := range eos {
				v, _ := eo.Value.(*ua.PublishedVariableDataType)
				c.published = append(c.published, v)
			}
		}
	}
	if act.reader != nil {
		if c.reader, err = readProps(ctx, t, act.reader, readerProps); err != nil {
			return nil, err
		}
		rg, err := parentOf(ctx, t, act.reader, id.HasDataSetReader)
		if err != nil {
			return nil, err
		}
		if c.rgroup, err = readProps(ctx, t, rg, rgroupProps); err != nil {
			return nil, err
		}
		conn, err := parentOf(ctx, t, rg, id.HasReaderGroup)
		if err != nil {
			return nil, err
		}
		if c.rconn, err = readProps(ctx, t, conn, connProps); err != nil {
			return nil, err
		}
		tv, err := readProps(ctx, t, act.reader, []string{"SubscribedDataSet/TargetVariables"})
		if err != nil {
			return nil, err
		}
		if eos, ok := valueOf(tv["SubscribedDataSet/TargetVariables"]).([]*ua.ExtensionObject); ok {
			for _, eo := range eos {
				v, _ := eo.Value.(*ua.FieldTargetDataType)
				c.targets = append(c.targets, v)
			}
		}
	}
	return c, nil
}

// readProps reads the values of the children of n named by paths (a
// BrowseName in namespace 0, or two joined by "/") in one Read. A child
// that is missing, other than one of optionalProps, or a value that cannot be
// read is an error: a configuration that cannot be read is not one that
// matches.
func readProps(ctx context.Context, t *target, n *ua.NodeID, paths []string) (map[string]*ua.Variant, error) {
	refs, err := t.children(ctx, n)
	if err != nil {
		return nil, err
	}
	read := &ua.ReadRequest{TimestampsToReturn: ua.TimestampsToReturnNeither}
	sub := map[string][]*ua.ReferenceDescription{}
	var names []string
	for _, p := range paths {
		parent, name, nested := cutPath(p)
		var node *ua.NodeID
		if !nested {
			node = child(refs, 0, p)
		} else {
			o := child(refs, 0, parent)
			if o == nil {
				return nil, fmt.Errorf("fxcm: %v has no %s", n, parent)
			}
			if sub[parent] == nil {
				if sub[parent], err = t.children(ctx, o); err != nil {
					return nil, err
				}
			}
			node = child(sub[parent], 0, name)
		}
		if node == nil {
			if optionalProps[p] {
				continue
			}
			return nil, fmt.Errorf("fxcm: %v has no %s", n, p)
		}
		names = append(names, p)
		read.NodesToRead = append(read.NodesToRead, &ua.ReadValueID{NodeID: node, AttributeID: ua.AttributeIDValue})
	}
	res, err := t.sess.Read(ctx, read)
	if err != nil {
		return nil, err
	}
	if len(res.Results) != len(names) {
		return nil, fmt.Errorf("fxcm: Read: %d results", len(res.Results))
	}
	out := map[string]*ua.Variant{}
	for i, dv := range res.Results {
		if dv == nil || bad(dv.Status) {
			return nil, fmt.Errorf("fxcm: the %s of %v was not read", names[i], n)
		}
		v := dv.Value
		if v == nil {
			v = &ua.Variant{}
		}
		out[names[i]] = v
	}
	return out, nil
}

func cutPath(p string) (parent, name string, nested bool) {
	for i := range len(p) {
		if p[i] == '/' {
			return p[:i], p[i+1:], true
		}
	}
	return "", p, false
}

// parentOf returns the source of the one inverse reference of type ref
// (namespace 0) of n: the WriterGroup of a DataSetWriter (HasDataSetWriter),
// the PubSubConnection of a group (HasWriterGroup, HasReaderGroup), the
// PublishedDataSet of a DataSetWriter (DataSetToWriter).
func parentOf(ctx context.Context, t *target, n *ua.NodeID, ref uint32) (*ua.NodeID, error) {
	res, err := t.sess.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
		NodeID: n, BrowseDirection: ua.BrowseDirectionInverse,
		ReferenceTypeID: ua.NewNumericNodeID(0, ref), ResultMask: uint32(ua.BrowseResultMaskAll),
	}}})
	if err != nil {
		return nil, err
	}
	if len(res.Results) != 1 || res.Results[0] == nil {
		return nil, fmt.Errorf("fxcm: Browse of %v: %d results", n, len(res.Results))
	}
	if sc := res.Results[0].StatusCode; sc != ua.StatusOK {
		return nil, sc
	}
	if err := complete(res.Results[0], n); err != nil {
		return nil, err
	}
	var out *ua.NodeID
	for _, r := range res.Results[0].References {
		parent := nodeids.Target(r)
		if parent == nil || r.IsForward {
			continue
		}
		if out != nil {
			return nil, fmt.Errorf("fxcm: %v has more than one parent by %d", n, ref)
		}
		out = parent
	}
	if out == nil {
		return nil, fmt.Errorf("fxcm: %v has no parent by %d", n, ref)
	}
	return out, nil
}

// sameComm reports whether c, the communication of the endpoint of ep, is
// the one cfg, the configuration of the set mapped to its server
// (prepareComm), gives it; why says what differs.
func sameComm(cfg *ua.PubSubConfiguration2DataType, ep *epRun, c *commActual) (ok bool, why string) {
	_, l := pubsubOf(ep.e)
	return sameCommAt(cfg, l, ep.e.conf.IsPersistent, c)
}

// sameCommAt is sameComm for the CommunicationLinks l and the IsPersistent of
// the endpoint.
func sameCommAt(cfg *ua.PubSubConfiguration2DataType, l *uafx.PubSubCommunicationLinkConfiguration, persistent bool, c *commActual) (ok bool, why string) {
	if cfg == nil || l == nil {
		return true, ""
	}
	if c.writer != nil {
		conn, g, w := writerAt(cfg, l.DataSetWriterRef)
		if w == nil {
			return false, "the configuration has no DataSetWriter for it"
		}
		if why := unprovableWriter(conn, g, w); why != "" {
			return false, why
		}
		uadp := g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
		switch {
		case w.DataSetWriterID != 0 && !sameU16(c.writer["DataSetWriterId"], w.DataSetWriterID):
			return false, "its DataSetWriterId"
		case !sameU32(c.writer["DataSetFieldContentMask"], uint32(w.DataSetFieldContentMask)):
			return false, "the DataSetFieldContentMask of its DataSetWriter"
		case !sameU32(c.writer["KeyFrameCount"], w.KeyFrameCount):
			return false, "the KeyFrameCount of its DataSetWriter"
		case !sameShownProperties(c.writer["DataSetWriterProperties"], withNotPersisted(w.DataSetWriterProperties, !persistent)):
			return false, "the DataSetWriterProperties of its DataSetWriter"
		case g.WriterGroupID != 0 && !sameU16(c.group["WriterGroupId"], g.WriterGroupID):
			return false, "its WriterGroupId"
		case !sameF64(c.group["PublishingInterval"], g.PublishingInterval):
			return false, "the PublishingInterval of its WriterGroup"
		case !sameF64(c.group["KeepAliveTime"], g.KeepAliveTime):
			return false, "the KeepAliveTime of its WriterGroup"
		case !sameU8(c.group["Priority"], g.Priority):
			return false, "the Priority of its WriterGroup"
		case !sameStr(c.group["HeaderLayoutUri"], g.HeaderLayoutURI):
			return false, "the HeaderLayoutUri of its WriterGroup"
		case !sameI32(c.group["SecurityMode"], int32(g.SecurityMode)):
			return false, "the SecurityMode of its WriterGroup"
		case !sameStr(c.group["SecurityGroupId"], g.SecurityGroupID):
			return false, "the SecurityGroupId of its WriterGroup"
		case !sameServices(c.group["SecurityKeyServices"], g.SecurityKeyServices):
			return false, "the SecurityKeyServices of its WriterGroup"
		case !sameU32(c.group["MaxNetworkMessageSize"], g.MaxNetworkMessageSize):
			return false, "the MaxNetworkMessageSize of its WriterGroup"
		case !noProperties(c.group["GroupProperties"]):
			return false, "the GroupProperties of its WriterGroup"
		case !noLocaleIDs(c.group["LocaleIds"]):
			return false, "the LocaleIds of its WriterGroup"
		case uadp.GroupVersion != 0 && !sameU32(c.group["MessageSettings/GroupVersion"], uadp.GroupVersion):
			return false, "the GroupVersion of its WriterGroup"
		case !sameI32(c.group["MessageSettings/DataSetOrdering"], int32(uadp.DataSetOrdering)):
			return false, "the DataSetOrdering of its WriterGroup"
		case !sameU32(c.group["MessageSettings/NetworkMessageContentMask"], uint32(uadp.NetworkMessageContentMask)):
			return false, "the NetworkMessageContentMask of its WriterGroup"
		case !sameF64(c.group["MessageSettings/SamplingOffset"], uadp.SamplingOffset):
			return false, "the SamplingOffset of its WriterGroup"
		case !isNullID(conn.PublisherID) && !sameVariant(c.wconn["PublisherId"], conn.PublisherID):
			return false, "the PublisherId of its PubSubConnection"
		case !noProperties(c.wconn["ConnectionProperties"]):
			return false, "the ConnectionProperties of its PubSubConnection"
		case !sameConn(c.wconn, conn):
			return false, "the transport of its PubSubConnection"
		case !samePublished(cfg, w.DataSetName, c.published):
			return false, "the PublishedData of its PublishedDataSet"
		}
	}
	if c.reader != nil {
		r := readerAt(cfg, l.DataSetReaderRef)
		if r == nil {
			return false, "the configuration has no DataSetReader for it"
		}
		conn := cfg.Connections[l.DataSetReaderRef.ConnectionIndex]
		rg := conn.ReaderGroups[l.DataSetReaderRef.GroupIndex]
		if why := unprovableReader(conn, rg, r); why != "" {
			return false, why
		}
		switch {
		case !isNullID(r.PublisherID) && !sameVariant(c.reader["PublisherId"], r.PublisherID):
			return false, "the PublisherId of its DataSetReader"
		case r.WriterGroupID != 0 && !sameU16(c.reader["WriterGroupId"], r.WriterGroupID):
			return false, "the WriterGroupId of its DataSetReader"
		case r.DataSetWriterID != 0 && !sameU16(c.reader["DataSetWriterId"], r.DataSetWriterID):
			return false, "the DataSetWriterId of its DataSetReader"
		case !sameU32(c.reader["DataSetFieldContentMask"], uint32(r.DataSetFieldContentMask)):
			return false, "the DataSetFieldContentMask of its DataSetReader"
		case !sameF64(c.reader["MessageReceiveTimeout"], r.MessageReceiveTimeout):
			return false, "the MessageReceiveTimeout of its DataSetReader"
		case !sameU32(c.reader["KeyFrameCount"], r.KeyFrameCount):
			return false, "the KeyFrameCount of its DataSetReader"
		case !sameStr(c.reader["HeaderLayoutUri"], r.HeaderLayoutURI):
			return false, "the HeaderLayoutUri of its DataSetReader"
		case !sameI32(c.reader["SecurityMode"], int32(r.SecurityMode)):
			return false, "the SecurityMode of its DataSetReader"
		case !sameStr(c.reader["SecurityGroupId"], r.SecurityGroupID):
			return false, "the SecurityGroupId of its DataSetReader"
		case !sameServices(c.reader["SecurityKeyServices"], r.SecurityKeyServices):
			return false, "the SecurityKeyServices of its DataSetReader"
		case !sameMetaData(c.reader["DataSetMetaData"], r.DataSetMetaData):
			return false, "the DataSetMetaData of its DataSetReader"
		case !sameShownProperties(c.reader["DataSetReaderProperties"], withNotPersisted(r.DataSetReaderProperties, !persistent)):
			return false, "the DataSetReaderProperties of its DataSetReader"
		case !sameI32(c.rgroup["SecurityMode"], int32(rg.SecurityMode)):
			return false, "the SecurityMode of its ReaderGroup"
		case !sameStr(c.rgroup["SecurityGroupId"], rg.SecurityGroupID):
			return false, "the SecurityGroupId of its ReaderGroup"
		case !sameServices(c.rgroup["SecurityKeyServices"], rg.SecurityKeyServices):
			return false, "the SecurityKeyServices of its ReaderGroup"
		case !sameU32(c.rgroup["MaxNetworkMessageSize"], rg.MaxNetworkMessageSize):
			return false, "the MaxNetworkMessageSize of its ReaderGroup"
		case !noProperties(c.rgroup["GroupProperties"]):
			return false, "the GroupProperties of its ReaderGroup"
		case !noProperties(c.rconn["ConnectionProperties"]):
			return false, "the ConnectionProperties of the PubSubConnection of its DataSetReader"
		case !sameConn(c.rconn, conn):
			return false, "the transport of the PubSubConnection of its DataSetReader"
		case !sameTargets(r, c.targets):
			return false, "the TargetVariables of its DataSetReader"
		}
	}
	return true, ""
}

// adoptFlows checks the identifiers the configuration leaves to be
// allocated across the flows of the run: a DataSetReader of an adoptable
// subscriber whose PublisherId, WriterGroupId or DataSetWriterId the
// configuration leaves open names those of the DataSetWriter of the
// publisher of its flow, when the run adopts that publisher (E.2.2: the
// subscriber side is configured with the publisher's ids); when the
// publisher is not an endpoint of the set, they are the configuration's.
// It reports whether a subscriber fails: then the run adopts nothing.
func (x *run) adoptFlows() (rejected bool) {
	pubs := map[*flow]*epRun{}
	for _, ep := range x.eps {
		if ep.adopt != nil && ep.e.outbound != nil && ep.comm != nil && ep.comm.writer != nil {
			pubs[ep.e.outbound] = ep
		}
	}
	for _, ep := range x.eps {
		if ep.adopt == nil || ep.e.inbound == nil || ep.comm == nil || ep.comm.reader == nil {
			continue
		}
		_, l := pubsubOf(ep.e)
		if ep.a.adoptCfg == nil || l == nil {
			continue
		}
		r := readerAt(ep.a.adoptCfg, l.DataSetReaderRef)
		if r == nil {
			continue
		}
		f := ep.e.inbound.flow
		p := pubs[f]
		inSet := slices.ContainsFunc(x.cfg.endpointsOf(f), func(e *endpoint) bool { return e.outbound == f })
		why := ""
		switch {
		case p != nil:
			switch {
			case isNullID(r.PublisherID) && !sameVariant(ep.comm.reader["PublisherId"], p.comm.wconn["PublisherId"]):
				why = "its PublisherId is not its publisher's"
			case r.WriterGroupID == 0 && !sameVariant(ep.comm.reader["WriterGroupId"], p.comm.group["WriterGroupId"]):
				why = "its WriterGroupId is not its publisher's"
			case r.DataSetWriterID == 0 && !sameVariant(ep.comm.reader["DataSetWriterId"], p.comm.writer["DataSetWriterId"]):
				why = "its DataSetWriterId is not its publisher's"
			}
		case inSet:
			why = "its publisher is not adopted"
		default:
			switch {
			case isNullID(r.PublisherID) && !isNullID(ep.comm.reader["PublisherId"]):
				why = "its PublisherId is not the configuration's"
			case r.WriterGroupID == 0 && !sameU16(ep.comm.reader["WriterGroupId"], 0):
				why = "its WriterGroupId is not the configuration's"
			case r.DataSetWriterID == 0 && !sameU16(ep.comm.reader["DataSetWriterId"], 0):
				why = "its DataSetWriterId is not the configuration's"
			}
		}
		if why != "" {
			x.m.log.Debug("fxcm: an endpoint was not adopted", "set", x.r.key.String(), "run", x.r.id, "endpoint", ep.e.conf.Name, "why", why)
			rejected = true
		}
	}
	return rejected
}

func sameConn(have map[string]*ua.Variant, want *ua.PubSubConnectionDataType) bool {
	if want == nil {
		return false
	}
	url, iface := "", ""
	if want.Address != nil {
		if a, ok := want.Address.Value.(*ua.NetworkAddressURLDataType); ok {
			url, iface = a.URL, a.NetworkInterface
		}
	}
	return sameStr(have["TransportProfileUri"], want.TransportProfileURI) && sameStr(have["Address/Url"], url) &&
		sameStr(have["Address/NetworkInterface"], iface)
}

// sameServices reports whether have, the SecurityKeyServices of a group or
// reader, are want: the same EndpointDescriptions, every field of them, in
// the same order (Part 14 §6.2.5.4). An absent Property and a null one are
// the empty array.
func sameServices(have *ua.Variant, want []*ua.EndpointDescription) bool {
	eps, ok := structuresOf(have)
	return ok && slices.EqualFunc(eps, want, func(h *ua.ExtensionObject, w *ua.EndpointDescription) bool {
		return w != nil && sameEO(h, ua.NewExtensionObject(w))
	})
}

// structuresOf are the elements of v, an array of a structure; an absent
// Property and a null one are the empty array.
func structuresOf(v *ua.Variant) ([]*ua.ExtensionObject, bool) {
	if valueOf(v) == nil {
		return nil, true
	}
	eos, ok := valueOf(v).([]*ua.ExtensionObject)
	return eos, ok
}

// sameShownProperties reports whether have, the DataSetWriterProperties or
// DataSetReaderProperties of a component, are want: the same KeyValuePairs in
// the same order (Part 14 §6.2.4.4, §6.2.9.12). Library interpretation: a
// property without a value in want is not proven equal, as the AC may show a
// property without its value ("properties may contain information that should
// not be visible", §6.2.2).
func sameShownProperties(have *ua.Variant, want []*ua.KeyValuePair) bool {
	kvs, ok := structuresOf(have)
	return ok && slices.EqualFunc(kvs, want, func(h *ua.ExtensionObject, w *ua.KeyValuePair) bool {
		return w != nil && valueOf(w.Value) != nil && sameEO(h, ua.NewExtensionObject(w))
	})
}

// noProperties reports whether v, the GroupProperties or ConnectionProperties of
// a component, has none: a configuration with some is not comparable
// (unprovableConn, unprovableWriter, unprovableReader). 0:NotPersisted FALSE,
// which the run sets above a persistent endpoint (fillNotPersisted), is the same
// as none (Part 14 §6.2.2 Table 4).
func noProperties(v *ua.Variant) bool {
	kvs, ok := structuresOf(v)
	return ok && !slices.ContainsFunc(kvs, func(eo *ua.ExtensionObject) bool {
		kv, _ := structure(eo).(*ua.KeyValuePair)
		if kv == nil || kv.Key == nil || kv.Key.NamespaceIndex != 0 || kv.Key.Name != notPersistedKey.Name {
			return true
		}
		np, isBool := valueOf(kv.Value).(bool)
		return !isBool || np
	})
}

// noLocaleIDs reports whether v, the LocaleIds of a WriterGroup, is empty or
// null (Part 14 §6.2.6.5); a configuration with some is not comparable.
func noLocaleIDs(v *ua.Variant) bool {
	if valueOf(v) == nil {
		return true
	}
	ids, ok := valueOf(v).([]string)
	return ok && len(ids) == 0
}

// securedWith reports whether a group or the reader of the endpoint has one
// of the SecurityGroups groups.
func (c *commActual) securedWith(groups map[string]bool) bool {
	for _, props := range []map[string]*ua.Variant{c.group, c.rgroup, c.reader} {
		if gid, ok := valueOf(props["SecurityGroupId"]).(string); ok && groups[gid] {
			return true
		}
	}
	return false
}

// Settings adoption cannot prove equal (library interpretation of design
// §6.6): the address space of Part 14 §9.1 shows them as Objects or
// structures whose content is transport or encoding specific, or the AC
// may not expose them. A configuration with one is never adopted: its
// endpoints are closed and created again. TransportSettings are among them:
// the members of the TransportSettings Objects are Optional (Part 14 §9.3.1)
// and do not tell which structure is configured.

// structure returns the structure of eo, nil if it has none that is known.
func structure(eo *ua.ExtensionObject) any {
	if extobj.Absent(eo) {
		return nil
	}
	v, _ := extobj.Structure(eo)
	return v
}

// unprovableConn says what of conn adoption cannot compare, "" for none.
func unprovableConn(conn *ua.PubSubConnectionDataType) string {
	switch {
	case len(conn.ConnectionProperties) > 0:
		return "its PubSubConnection has ConnectionProperties"
	case !extobj.Absent(conn.TransportSettings):
		return "its PubSubConnection has TransportSettings"
	case extobj.Absent(conn.Address):
		return "its PubSubConnection has no Address"
	}
	if _, ok := structure(conn.Address).(*ua.NetworkAddressURLDataType); !ok {
		return "its PubSubConnection has an Address that is not a NetworkAddressUrl"
	}
	return ""
}

// unprovableWriter says what of the writer w, its group g and connection
// conn adoption cannot compare, "" for none. The WriterGroup's
// MessageSettings must be UADP (Part 14 §6.3.1.1), which it compares.
func unprovableWriter(conn *ua.PubSubConnectionDataType, g *ua.WriterGroupDataType, w *ua.DataSetWriterDataType) string {
	if why := unprovableConn(conn); why != "" {
		return why
	}
	uadp, ok := structure(g.MessageSettings).(*ua.UADPWriterGroupMessageDataType)
	switch {
	case !ok:
		return "its WriterGroup has no UADP MessageSettings"
	case len(uadp.PublishingOffset) > 0:
		return "its WriterGroup has a PublishingOffset"
	case !extobj.Absent(g.TransportSettings):
		return "its WriterGroup has TransportSettings"
	case len(g.GroupProperties) > 0, len(g.LocaleIDs) > 0:
		return "its WriterGroup has GroupProperties or LocaleIds"
	case !extobj.Absent(w.TransportSettings), !extobj.Absent(w.MessageSettings):
		return "its DataSetWriter has TransportSettings or MessageSettings"
	}
	return ""
}

// unprovableReader says what of the reader r, its group rg and connection
// conn adoption cannot compare, "" for none.
func unprovableReader(conn *ua.PubSubConnectionDataType, rg *ua.ReaderGroupDataType, r *ua.DataSetReaderDataType) string {
	if why := unprovableConn(conn); why != "" {
		return why
	}
	switch {
	case !extobj.Absent(rg.TransportSettings), !extobj.Absent(rg.MessageSettings):
		return "its ReaderGroup has TransportSettings or MessageSettings"
	case len(rg.GroupProperties) > 0:
		return "its ReaderGroup has GroupProperties"
	case !extobj.Absent(r.TransportSettings), !extobj.Absent(r.MessageSettings):
		return "its DataSetReader has TransportSettings or MessageSettings"
	}
	if !extobj.Absent(r.SubscribedDataSet) {
		if _, ok := structure(r.SubscribedDataSet).(*ua.TargetVariablesDataType); !ok {
			return "its DataSetReader has a SubscribedDataSet that is not TargetVariables"
		}
	}
	return ""
}

// sameMetaData reports whether have, the DataSetMetaData of a reader, has
// the fields of want (none for nil): by Name, BuiltInType, DataType and
// ValueRank (Part 14 §6.2.3.2.2). Its ConfigurationVersion, which the AC
// may set, is not compared.
func sameMetaData(have *ua.Variant, want *ua.DataSetMetaDataType) bool {
	var md *ua.DataSetMetaDataType
	switch v := valueOf(have).(type) {
	case *ua.DataSetMetaDataType:
		md = v
	case *ua.ExtensionObject:
		if v != nil {
			md, _ = v.Value.(*ua.DataSetMetaDataType)
		}
	}
	var hf, wf []*ua.FieldMetaData
	if md != nil {
		hf = md.Fields
	}
	if want != nil {
		wf = want.Fields
	}
	if len(hf) != len(wf) {
		return false
	}
	for i, w := range wf {
		h := hf[i]
		if h == nil || w == nil {
			if h != w {
				return false
			}
			continue
		}
		if h.Name != w.Name || h.BuiltInType != w.BuiltInType || !h.DataType.Equal(w.DataType) || h.ValueRank != w.ValueRank {
			return false
		}
	}
	return true
}

// samePublished reports whether have is the PublishedData of the
// PublishedDataSet name of cfg.
func samePublished(cfg *ua.PubSubConfiguration2DataType, name string, have []*ua.PublishedVariableDataType) bool {
	for _, p := range cfg.PublishedDataSets {
		if p == nil || p.Name != name || p.DataSetSource == nil {
			continue
		}
		items, ok := p.DataSetSource.Value.(*ua.PublishedDataItemsDataType)
		return ok && samePublishedData(have, items.PublishedData)
	}
	return false
}

// sameTargets reports whether have are the TargetVariables of r.
func sameTargets(r *ua.DataSetReaderDataType, have []*ua.FieldTargetDataType) bool {
	var want []*ua.FieldTargetDataType
	if r.SubscribedDataSet != nil {
		if tv, ok := r.SubscribedDataSet.Value.(*ua.TargetVariablesDataType); ok {
			want = tv.TargetVariables
		}
	}
	if len(have) != len(want) {
		return false
	}
	for i, w := range want {
		h := have[i]
		if h == nil || w == nil {
			if h != w {
				return false
			}
			continue
		}
		if !h.TargetNodeID.Equal(w.TargetNodeID) || h.AttributeID != w.AttributeID || h.WriteIndexRange != w.WriteIndexRange ||
			h.ReceiverIndexRange != w.ReceiverIndexRange || !sameGUID(h.DataSetFieldID, w.DataSetFieldID) ||
			h.OverrideValueHandling != w.OverrideValueHandling || !sameValue(h.OverrideValue, w.OverrideValue) {
			return false
		}
	}
	return true
}

// sameGUID compares two GUIDs of which either may be absent: absent and
// the null GUID are the same.
func sameGUID(a, b *ua.GUID) bool {
	switch {
	case nullGUID(a) || nullGUID(b):
		return nullGUID(a) && nullGUID(b)
	}
	return a.String() == b.String()
}

// valueOf is the value of v; an absent Property (an optional one the AC
// does not have) has none.
func valueOf(v *ua.Variant) any {
	if v == nil {
		return nil
	}
	return v.Value()
}

func sameU8(v *ua.Variant, want uint8) bool {
	x, ok := valueOf(v).(uint8)
	return ok && x == want
}

func sameU16(v *ua.Variant, want uint16) bool {
	x, ok := valueOf(v).(uint16)
	return ok && x == want
}

func sameU32(v *ua.Variant, want uint32) bool {
	x, ok := valueOf(v).(uint32)
	return ok && x == want
}

func sameI32(v *ua.Variant, want int32) bool {
	x, ok := valueOf(v).(int32)
	return ok && x == want
}

func sameF64(v *ua.Variant, want float64) bool {
	x, ok := valueOf(v).(float64)
	return ok && (x == want || math.IsNaN(x) && math.IsNaN(want))
}

func sameStr(v *ua.Variant, want string) bool {
	x, ok := valueOf(v).(string)
	return ok && x == want || valueOf(v) == nil && want == ""
}
