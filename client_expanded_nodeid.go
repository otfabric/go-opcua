// SPDX-License-Identifier: MIT

package opcua

import (
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

// localNodeID returns the NodeId of e on the server the client is connected
// to. With a NamespaceUri, "the NamespaceIndex inside the NodeId shall be
// ignored" (OPC 10000-6 §5.2.2.10): the index is that of the URI in the
// NamespaceArray the client has cached ([Client.Namespaces]). It is false for
// a node of another server (ServerIndex) and for a URI the client does not
// know.
func (c *Client) localNodeID(e *ua.ExpandedNodeID) (*ua.NodeID, bool) {
	if e == nil || e.NodeID == nil || e.ServerIndex != 0 {
		return nil, false
	}
	if e.NamespaceURI == "" {
		return e.NodeID, true
	}
	i := slices.Index(c.Namespaces(), e.NamespaceURI)
	if i < 0 || i > 0xFFFF {
		return nil, false
	}
	ns := uint16(i)
	n := ua.NewNodeIDFromExpandedNodeID(e)
	switch n.Type() {
	case ua.NodeIDTypeTwoByte, ua.NodeIDTypeFourByte, ua.NodeIDTypeNumeric:
		return ua.NewNumericNodeID(ns, n.IntID()), true
	default:
		_ = n.SetNamespace(ns) // the other types hold every index
		return n, true
	}
}

// localize puts the local NodeId in place of one that has a NamespaceUri; what
// localNodeID does not know stays as it is.
func (c *Client) localize(e **ua.ExpandedNodeID) {
	if *e == nil || (*e).NamespaceURI == "" {
		return
	}
	if n, ok := c.localNodeID(*e); ok {
		*e = ua.NewExpandedNodeID(n, "", 0)
	}
}

// localizeReferences localizes the references of Browse and BrowseNext results.
func (c *Client) localizeReferences(results []*ua.BrowseResult) {
	for _, res := range results {
		if res == nil {
			continue
		}
		for _, r := range res.References {
			if r != nil {
				c.localize(&r.NodeID)
				c.localize(&r.TypeDefinition)
			}
		}
	}
}

// localizeTargets localizes the targets of TranslateBrowsePathsToNodeIds
// results.
func (c *Client) localizeTargets(results []*ua.BrowsePathResult) {
	for _, res := range results {
		if res == nil {
			continue
		}
		for _, t := range res.Targets {
			if t != nil {
				c.localize(&t.TargetID)
			}
		}
	}
}

// localizeDataSets localizes the NodeIds of the data sets of QueryFirst and
// QueryNext results.
func (c *Client) localizeDataSets(sets []*ua.QueryDataSet) {
	for _, s := range sets {
		if s != nil {
			c.localize(&s.NodeID)
			c.localize(&s.TypeDefinitionNode)
		}
	}
}

// localTarget returns the NodeId of a target in a response of the client, nil
// for one that is not of this server or of a namespace it does not know.
func localTarget(e *ua.ExpandedNodeID) *ua.NodeID {
	if e == nil || e.ServerIndex != 0 || e.NamespaceURI != "" {
		return nil
	}
	return e.NodeID
}
