// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	stderrors "errors"
	"fmt"
	"maps"
	"slices"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/ua"
)

// "The Server shall not modify or delete entries of the namespace table while
// any client has an open session to the Server, because clients may cache the
// namespace table" (OPC 10000-5 §6.3.1), but a new session may find another
// one. The MonitoredItems of a Subscription that is created again in a new
// session are therefore those of the namespaces, not of the indexes (the
// ConformanceUnit Session Client Renew NodeIds: "If changes occurred the
// Client has to recalculate the Namespace Indices of the respective NodeIds").

// namespacesWith returns the namespace table of v, the items of a request the
// caller of the client made. "A Server may add entries to the namespace table"
// (OPC 10000-5 §6.3.1): an index past the cached table is in one that is read
// again.
func namespacesWith(ctx context.Context, c *Client, v any) []string {
	ns := c.Namespaces()
	if len(ns) == 0 || c.cfg.skipNamespaceUpdate || nsindex.Within(v, len(ns)) {
		return ns
	}
	if err := c.UpdateNamespaces(ctx); err != nil {
		c.cfg.logger.Debug("reading the NamespaceArray for an unknown index failed", "error", err)
	}
	return c.Namespaces()
}

// sessionNamespaces returns the namespace table of the session the client has
// now, which it reads when the cached one is that of an earlier session; read
// tells that it did. Without a namespace table ([SkipNamespaceUpdate]) it is
// the cached one.
func (c *Client) sessionNamespaces(ctx context.Context) (ns []string, read bool, err error) {
	if !c.cfg.skipNamespaceUpdate && c.namespacesOf.Load() != c.Session() {
		if err := c.UpdateNamespaces(ctx); err != nil {
			return nil, false, err
		}
		read = true
	}
	return c.Namespaces(), read, nil
}

// remapped returns the monitored items, by the ids the caller knows them by,
// with the namespace indexes of the session the client has now. Without a
// namespace table ([SkipNamespaceUpdate]) the indexes stay as they are. It
// fails for an item with a namespace the server does not have.
func (s *Subscription) remapped(ctx context.Context, items map[uint32]*monitoredItem) (map[uint32]*monitoredItem, error) {
	known := false
	for _, mi := range items {
		known = known || len(mi.itemNS) > 0 || len(mi.paramsNS) > 0
	}
	if !known {
		return items, nil
	}
	c := s.c
	ns, read, err := c.sessionNamespaces(ctx)
	if err != nil {
		return nil, err
	}
	out, err := mapItems(items, ns)
	if stderrors.Is(err, errors.ErrNamespaceNotFound) && !read && !c.cfg.skipNamespaceUpdate {
		// The server may have added the namespace since.
		if err := c.UpdateNamespaces(ctx); err != nil {
			return nil, err
		}
		return mapItems(items, c.Namespaces())
	}
	return out, err
}

// mapItems maps the namespace indexes of items to those of the table ns.
func mapItems(items map[uint32]*monitoredItem, ns []string) (map[uint32]*monitoredItem, error) {
	out := make(map[uint32]*monitoredItem, len(items))
	for _, id := range slices.Sorted(maps.Keys(items)) {
		mi, err := mapItem(items[id], ns)
		if err != nil {
			return nil, fmt.Errorf("opcua: monitored item %d: %w", id, err)
		}
		out[id] = mi
	}
	return out, nil
}

// mapItem maps the namespace indexes of mi to those of the table ns. The
// request of the caller is not changed.
func mapItem(mi *monitoredItem, ns []string) (*monitoredItem, error) {
	item, err := mapped(mi.itemNS, ns, mi.req.ItemToMonitor)
	if err != nil {
		return nil, err
	}
	params, err := mapped(mi.paramsNS, ns, mi.req.RequestedParameters)
	if err != nil {
		return nil, err
	}
	if params != nil && mi.req.RequestedParameters.Filter == nil {
		params.Filter = nil
	}
	req := *mi.req
	req.ItemToMonitor, req.RequestedParameters = item, params
	cp := *mi
	cp.req = &req
	if len(mi.itemNS) > 0 {
		cp.itemNS = ns
	}
	if len(mi.paramsNS) > 0 {
		cp.paramsNS = ns
	}
	return &cp, nil
}

// mapped returns v with the namespace indexes of the table to in place of
// those of from: v itself if from is not known or is the same table.
func mapped[T any](from, to []string, v *T) (*T, error) {
	if v == nil || len(from) == 0 || slices.Equal(from, to) {
		return v, nil
	}
	cp, err := nsindex.Copy(nsindex.New(from, to), v)
	if stderrors.Is(err, nsindex.ErrNamespace) {
		// Not created on another node: the status is that of a node the
		// server does not have ("The node id refers to a node that does not
		// exist in the server address space").
		return nil, fmt.Errorf("%w: %w: %w", errors.ErrNamespaceNotFound, err, ua.StatusBadNodeIDUnknown)
	}
	return cp, err
}

// registeredNode is a NodeId RegisterNodes returned: node is the one it stands
// for in the session in.
type registeredNode struct {
	node *ua.NodeID
	in   *Session
}

// sendRegister sends a RegisterNodes request and remembers the NodeIds that
// stand for others.
func (c *Client) sendRegister(ctx context.Context, req *ua.RegisterNodesRequest) (*ua.RegisterNodesResponse, error) {
	ctx, sentIn := c.withSentIn(ctx)
	res, err := send[ua.RegisterNodesResponse](ctx, c, req)
	if err != nil {
		return nil, err
	}
	in := sentIn.Load()
	c.registeredMu.Lock()
	defer c.registeredMu.Unlock()
	maps.DeleteFunc(c.registered, func(_ string, r registeredNode) bool { return r.in != in })
	for i, alias := range res.RegisteredNodeIDs {
		if i >= len(req.NodesToRegister) || req.NodesToRegister[i] == nil || alias == nil || alias.Equal(req.NodesToRegister[i]) {
			continue
		}
		if c.registered == nil {
			c.registered = map[string]registeredNode{}
		}
		c.registered[alias.String()] = registeredNode{node: req.NodesToRegister[i], in: in}
	}
	return res, nil
}

// sendUnregister sends an UnregisterNodes request.
func (c *Client) sendUnregister(ctx context.Context, req *ua.UnregisterNodesRequest) (*ua.UnregisterNodesResponse, error) {
	res, err := send[ua.UnregisterNodesResponse](ctx, c, req)
	if err != nil {
		return nil, err
	}
	c.registeredMu.Lock()
	defer c.registeredMu.Unlock()
	for _, n := range req.NodesToUnregister {
		delete(c.registered, n.String())
	}
	return res, nil
}

// lasting returns req as it is created again in another session: with the
// NodeId that was registered in place of the registered one, which is "only
// guaranteed to be valid within the current Session" (OPC 10000-4 §5.9.5.1).
func (c *Client) lasting(req *ua.MonitoredItemCreateRequest) *ua.MonitoredItemCreateRequest {
	if req.ItemToMonitor == nil {
		return req
	}
	c.registeredMu.Lock()
	r, ok := c.registered[req.ItemToMonitor.NodeID.String()]
	c.registeredMu.Unlock()
	if !ok || r.in != c.Session() {
		return req
	}
	item, cp := *req.ItemToMonitor, *req
	item.NodeID = r.node
	cp.ItemToMonitor = &item
	return &cp
}
