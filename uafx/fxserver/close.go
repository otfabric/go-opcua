// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
)

func (c *Connections) closeHandler(ac *automationComponent) server.MethodHandler {
	return func(ctx context.Context, obj, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		returned := false
		defer func() {
			if !returned {
				// A callback of the application panicked or ended the
				// goroutine. The checks of all elements come before the
				// first change; an element closed before the failure stays
				// closed (Part 81 Table 24 has a result per element).
				c.auditCall(ctx, ac, method, args, nil, ua.StatusBadInternalError)
				c.logCall(ctx, ac, "CloseConnections", ua.StatusBadInternalError)
			}
		}()
		out, sc := c.closeCall(ctx, ac, args)
		returned = true
		c.auditCall(ctx, ac, method, args, out, sc)
		c.logCall(ctx, ac, "CloseConnections", sc)
		return out, sc
	}
}

// closeCall runs a CloseConnections call (Part 81 §6.2.5): it returns
// Uncertain when an element fails (Table 23) and one StatusCode per element
// (Table 24).
func (c *Connections) closeCall(ctx context.Context, ac *automationComponent, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in fxmethod.AutomationComponentTypeCloseConnectionsInput
	if sc := methodargs.Unpack(ctx, fxmethod.AutomationComponentTypeCloseConnections, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	nodes, remove := in.ConnectionEndpoints, in.Remove
	if sc := c.lockCall(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer c.unlockCall()
	if c.closed.Load() {
		// Connections.Close ran: nothing is closed. Table 23 of Part 81
		// lists Uncertain only, for errors of single Connections; this
		// is no such error, and Bad_InvalidState is the general code of
		// an operation that cannot run in the current state (Part 4
		// §7.38.2, Table 178): a library interpretation, as for
		// EstablishConnections (Table 9).
		return nil, ua.StatusBadInvalidState
	}
	scope := map[string]bool{}
	for _, fe := range c.functionalEntities(ac) {
		scope[fe.String()] = true
	}
	// The checks of all elements come before the first change. Table 24 has a result
	// per element: those that are refused do not hold back the others.
	results := make([]ua.StatusCode, len(nodes))
	found := make([]*endpoint, len(nodes))
	closing := map[*endpoint]bool{}
	for i, n := range nodes {
		if found[i], results[i] = c.closeable(n, scope); found[i] != nil {
			closing[found[i]] = true
		}
	}
	for i, e := range found {
		if e != nil {
			results[i] = c.mayClose(ctx, e, remove, closing)
		}
	}
	status := ua.StatusOK
	changed := false
	for i, n := range nodes {
		if results[i] == ua.StatusOK {
			// Once more: the element before may be the same endpoint.
			if found[i], results[i] = c.closeable(n, scope); found[i] != nil {
				changed = true
				results[i] = c.closeOne(found[i], remove)
			}
		}
		if results[i] != ua.StatusOK {
			status = ua.StatusUncertain
		}
	}
	if changed {
		c.refreshAll()
		c.persistServerPubSub(ctx)
	}
	out := fxmethod.AutomationComponentTypeCloseConnectionsOutput{Results: results}
	return out.Pack(), status
}

// closeable returns the endpoint n that a CloseConnections of the AutomationComponent
// with the FunctionalEntities scope closes, or nil and the result (Part 81 Table 24).
func (c *Connections) closeable(n *ua.NodeID, scope map[string]bool) (*endpoint, ua.StatusCode) {
	if isNull(n) {
		return nil, ua.StatusBadNodeIDInvalid
	}
	if c.node(n) == nil {
		return nil, ua.StatusBadNodeIDUnknown
	}
	c.mu.Lock()
	e := c.endpoints[n.String()]
	c.mu.Unlock()
	switch {
	case e != nil && scope[e.fe.String()]:
		return e, ua.StatusOK
	case e != nil || c.isA(n, fxacid.ConnectionEndpointType):
		// A ConnectionEndpoint of another AutomationComponent.
		return nil, ua.StatusBadNodeIDUnknown
	}
	return nil, ua.StatusBadInvalidArgument
}

// mayClose makes the checks of the close of e by the caller of ctx, with the
// endpoints closing in the same call, before anything changes.
func (c *Connections) mayClose(ctx context.Context, e *endpoint, remove bool, closing map[*endpoint]bool) ua.StatusCode {
	if remove {
		// Remove releases the ControlGroups e controls (§6.2.5.2):
		// the ControlAuthorizer decides.
		for _, g := range c.endpointGroups(e) {
			if sc := c.authorize(ctx, ControlRequest{Operation: ControlCloseRemove, Group: g, Endpoint: e.id}); sc != ua.StatusOK {
				return sc
			}
		}
	}
	if sc := c.mayChangePubSub(ctx, e, remove, closing); sc != ua.StatusOK {
		return sc
	}
	return c.checkClose(e)
}

// mayChangePubSub checks that the caller of ctx may disable and remove the components
// that the close of e disables and removes, as the Disable and Remove Methods of Part
// 14 would (server.Server.CheckPubSubDisable, CheckPubSubRemove). It is the policy of
// this library: Part 81 §6.2.5.1 recommends a Role for the Method and says nothing of
// Part 14. What the server closes by itself, such as an endpoint whose CleanupTimeout
// expired, an aborted call or a removal it completes after a restart, has no caller and
// does not come here.
//
// The endpoints closing in the same call count as closed. Groups, PubSubConnections and
// PublishedDataSets that go once nothing uses them need the rights also when something
// still does.
func (c *Connections) mayChangePubSub(ctx context.Context, e *endpoint, remove bool, closing map[*endpoint]bool) ua.StatusCode {
	rt := c.srv.PubSub()
	var removed []pubsub.ComponentID
	c.mu.Lock()
	links := []struct {
		n      *ua.NodeID
		reader bool
	}{{e.reader, true}, {e.writer, false}}
	var pending []pruneItem
	if remove {
		pending = slices.Clone(e.pending)
	}
	c.mu.Unlock()
	for _, x := range links {
		cid, ok := c.componentOf(x.n)
		if !ok {
			continue
		}
		stays, demanded, own := c.usage(x.n, closing)
		if demanded {
			continue
		}
		if sc := c.srv.CheckPubSubDisable(ctx, cid); sc != ua.StatusOK {
			return sc
		}
		if remove && own && !stays {
			removed = append(removed, cid)
			pending = append(pending, c.related(cid, x.reader))
		}
	}
	for _, it := range pending {
		pds, _ := rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, it.pds)
		for _, cid := range []pubsub.ComponentID{it.group, it.conn, pds} {
			c.mu.Lock()
			created := cid != 0 && c.created[cid]
			c.mu.Unlock()
			if _, err := rt.Component(cid); created && err == nil {
				removed = append(removed, cid)
			}
		}
	}
	for _, cid := range removed {
		if sc := c.srv.CheckPubSubRemove(ctx, cid); sc != ua.StatusOK {
			return sc
		}
	}
	return ua.StatusOK
}

// usage reports of the DataSetReader or DataSetWriter n whether an endpoint other than
// those closing references it (stays) or demands it enabled (demanded), and whether one
// of the closing ones that reference it owns it (own), which the last of them has then
// (handOver).
func (c *Connections) usage(n *ua.NodeID, closing map[*endpoint]bool) (stays, demanded, own bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range c.endpoints {
		reader, writer := o.reader != nil && o.reader.Equal(n), o.writer != nil && o.writer.Equal(n)
		switch {
		case !reader && !writer:
		case closing[o]:
			own = own || reader && o.ownReader || writer && o.ownWriter
		default:
			stays = true
			demanded = demanded || o.demand
		}
	}
	return stays, demanded, own
}

// closeOne closes e after its checks (mayClose).
func (c *Connections) closeOne(e *endpoint, remove bool) ua.StatusCode {
	// The elements before it may have taken the last version.
	if sc := c.checkClose(e); sc != ua.StatusOK {
		return sc
	}
	c.mu.Lock()
	persistent := e.persistent
	demanded := e.demand
	c.mu.Unlock()
	if persistent && c.pers != nil {
		return c.closePersistent(e, remove)
	}
	sc := c.closeEndpoint(e, remove)
	if demanded && !remove && sc == ua.StatusOK {
		// Disabled: a modification (Part 81 Table 74); the
		// persistent ones get it with their records
		// (disablePersistent).
		c.touch(e, time.Now())
	}
	return sc
}

// checkClose checks before anything changes that what the close of e changes of
// the PubSub configuration has a ConfigurationVersion (Part 14 §9.1.3.2): an e
// without components changes none.
func (c *Connections) checkClose(e *endpoint) ua.StatusCode {
	c.mu.Lock()
	none := e.reader == nil && e.writer == nil && len(e.pending) == 0
	c.mu.Unlock()
	if none {
		return ua.StatusOK
	}
	if err := c.srv.CheckPubSubConfigurationChange(); err != nil {
		c.log.Warn("uafx: CloseConnections: the PubSub configuration cannot be changed", "endpoint", e.id, "error", err)
		return badStatusOf(err)
	}
	return ua.StatusOK
}

// closeEndpoint disables the DataSetReader and DataSetWriter of e that no
// other endpoint references and stops its CleanupTimeout processing (Part
// 81 §6.2.5.2). With remove it also removes what EstablishConnections
// created for it: the reader and writer its calls configured, unless another
// endpoint references them, and e itself unless it is preconfigured, which
// keeps its nodes, loses its References to the removed reader and writer
// and its RelatedEndpoint, and can be used again. A group, PubSubConnection
// or PublishedDataSet an EstablishConnections call added for the removed
// reader or writer goes too once nothing uses it ("all related
// communication model Objects if not referenced from other
// ConnectionEndpoints"); preconfigured ones stay (prune). A removal that
// fails there is the result too, and the endpoint stays until a later
// close removes what is left.
//
// It returns Good, or the status of the first PubSub operation that failed:
// Table 24 has no code for that, so it is the StatusCode the runtime gives,
// or Bad_InternalError. A failure leaves e and its References to what is
// left in place, so that the caller sees the endpoint and can close it
// again. A reader or writer that is disabled already, or no longer exists,
// is not a failure.
func (c *Connections) closeEndpoint(e *endpoint, remove bool) ua.StatusCode {
	c.mu.Lock()
	e.cleanupOff = true
	e.deadline = timeZero
	demand := e.demand
	e.demand = false
	reader, writer, ownReader, ownWriter := e.reader, e.writer, e.ownReader, e.ownWriter
	c.mu.Unlock()
	status := ua.StatusOK
	fail := func(op string, cid pubsub.ComponentID, err error) {
		c.log.Warn("uafx: CloseConnections: "+op, "endpoint", e.id, "component", cid, "error", err)
		if status == ua.StatusOK {
			status = badStatusOf(err)
		}
	}
	for _, x := range []struct {
		n      *ua.NodeID
		own    bool
		reader bool
	}{{reader, ownReader, true}, {writer, ownWriter, false}} {
		if x.n == nil {
			continue
		}
		if c.shared(e, x.n) {
			// Another endpoint references it: it is not removed, and
			// it is disabled once no endpoint that references it
			// demands it. A removed owner hands over its ownership.
			if remove && x.own {
				c.handOver(e, x.n)
				c.setLinkLocked(e, x.reader, nil, false)
			}
			if c.needed(e, x.n) {
				continue
			}
			cid, ok := c.componentOf(x.n)
			if !ok {
				continue
			}
			var derr error
			if terr := c.change(func(*pubsub.PubSub) error {
				derr = c.ops.disable(cid)
				if errors.Is(derr, ua.StatusBadInvalidState) {
					derr = nil
				}
				return nil
			}); terr != nil {
				derr = terr
			}
			if derr != nil {
				fail("disable", cid, derr)
			}
			continue
		}
		cid, ok := c.componentOf(x.n)
		if !ok {
			// Gone already: nothing to disable or remove.
			if remove && x.own {
				c.setLinkLocked(e, x.reader, nil, false)
			}
			continue
		}
		// The disable and removal run in the PubSub transaction of the
		// server, so that no CloseAndUpdate that read the configuration
		// before them puts the component back.
		var derr, rerr error
		var it pruneItem
		// The transaction can fail after the callback succeeded: the
		// PubSub configuration hook (the persistence of this package)
		// refused it and the runtime is back to where it was, the
		// disable and the removal undone. Then nothing changed here
		// either.
		terr := c.change(func(*pubsub.PubSub) error {
			derr = c.ops.disable(cid)
			if errors.Is(derr, ua.StatusBadInvalidState) {
				derr = nil // disabled already
			}
			if !remove || !x.own {
				return nil
			}
			// Removing stops the component as well: a failed disable
			// matters only if the removal fails too.
			remover := c.ops.removeWriter
			if x.reader {
				remover = c.ops.removeReader
			}
			it = c.related(cid, x.reader)
			rerr = remover(cid)
			return nil
		})
		if terr != nil {
			op := "disable"
			if remove && x.own {
				op = "remove"
			}
			fail(op, cid, terr)
			continue
		}
		if !remove || !x.own {
			if derr != nil {
				fail("disable", cid, derr)
			}
			continue
		}
		if rerr != nil && !errors.Is(rerr, ua.StatusBadNotFound) {
			fail("remove", cid, errors.Join(derr, rerr))
			continue
		}
		c.mu.Lock()
		e.pending = append(e.pending, it)
		c.mu.Unlock()
		c.setLinkLocked(e, x.reader, nil, false)
	}
	if status == ua.StatusOK && remove {
		status = c.prune(e)
	}
	if status != ua.StatusOK {
		if !remove {
			// Not disabled after all: it still demands what is left.
			c.mu.Lock()
			e.demand = demand
			c.mu.Unlock()
		}
		return status
	}
	switch {
	case remove && e.created:
		c.deleteEndpoint(e)
	case remove:
		// A preconfigured endpoint stays; the RelatedEndpoint the call set
		// goes, so that it is no longer in use (Part 81 Table 12), and so
		// do its ControlGroups (§6.2.5.2).
		c.write(c.childID(e.id, "RelatedEndpoint"), &ua.Variant{})
		c.releaseEndpoint(e)
	}
	return ua.StatusOK
}

// related returns what the removal of the DataSetReader or DataSetWriter
// cid may leave to prune: its group, the group's PubSubConnection and, for
// a writer, the Name of its PublishedDataSet.
func (c *Connections) related(cid pubsub.ComponentID, reader bool) pruneItem {
	rt := c.srv.PubSub()
	var it pruneItem
	if info, err := rt.Component(cid); err == nil {
		it.group = info.Parent
		if g, err := rt.Component(it.group); err == nil {
			it.conn = g.Parent
		}
	}
	if !reader {
		if dw, err := rt.DataSetWriterConfig(cid); err == nil {
			it.pds = dw.DataSetName
		}
	}
	return it
}

// pruneItem is what the removal of one DataSetReader or DataSetWriter may
// leave to remove: its group, the group's PubSubConnection and, for a
// writer, the Name of its PublishedDataSet.
type pruneItem struct {
	group, conn pubsub.ComponentID
	pds         string
}

// prune removes the pending items of e: a group and then its
// PubSubConnection when an EstablishConnections call created them and they
// are empty, and a PublishedDataSet a call created that no DataSetWriter
// uses (Part 81 §6.2.5.2). Preconfigured and shared components stay. It
// returns Good, or the status of the first removal that failed; what
// failed stays pending, so that the endpoint stays and a later
// CloseConnections tries again.
func (c *Connections) prune(e *endpoint) ua.StatusCode {
	c.mu.Lock()
	n := len(e.pending)
	c.mu.Unlock()
	status := ua.StatusOK
	var left []int // indexes into e.pending, whose items change may move
	for i := range n {
		// The item as it is now: a refused transaction before it may
		// have moved its components (change).
		c.mu.Lock()
		it := e.pending[i]
		c.mu.Unlock()
		// What is in use and what goes is decided and done in one PubSub
		// transaction: a component another client adds meanwhile is
		// neither removed with it nor lost (Part 14 §9.1.2: the mechanisms
		// coordinate access to the configuration).
		// The provenance of what goes (c.created) changes only once the
		// transaction succeeded: a hook that refuses it puts the
		// components back, created by the endpoints as before.
		var sc ua.StatusCode
		var gone []pubsub.ComponentID
		terr := c.change(func(*pubsub.PubSub) error {
			sc = c.pruneOne(e, it, &gone)
			return nil
		})
		if terr != nil {
			c.log.Warn("uafx: CloseConnections: prune", "endpoint", e.id, "error", terr)
			sc = badStatusOf(terr)
		} else {
			c.mu.Lock()
			for _, id := range gone {
				delete(c.created, id)
			}
			c.mu.Unlock()
		}
		if sc != ua.StatusOK {
			left = append(left, i)
			if status == ua.StatusOK {
				status = sc
			}
		}
	}
	c.mu.Lock()
	kept := make([]pruneItem, 0, len(left))
	for _, i := range left {
		kept = append(kept, e.pending[i])
	}
	e.pending = kept
	c.mu.Unlock()
	return status
}

// pruneOne prunes it in the PubSub transaction; what it removed is added
// to gone.
func (c *Connections) pruneOne(e *endpoint, it pruneItem, gone *[]pubsub.ComponentID) ua.StatusCode {
	rt := c.srv.PubSub()
	created := func(id pubsub.ComponentID) bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return id != 0 && c.created[id]
	}
	exists := func(id pubsub.ComponentID) bool {
		_, err := rt.Component(id)
		return err == nil
	}
	children := func(id pubsub.ComponentID) bool {
		for _, ci := range rt.Components() {
			if ci.Parent == id && ci.Kind != pubsub.KindPublishedDataSet {
				return true
			}
		}
		return false
	}
	remove := func(id pubsub.ComponentID, op string, f func(pubsub.ComponentID) error) ua.StatusCode {
		if err := f(id); err != nil && !errors.Is(err, ua.StatusBadNotFound) {
			c.log.Warn("uafx: CloseConnections: "+op, "endpoint", e.id, "component", id, "error", err)
			return badStatusOf(err)
		}
		*gone = append(*gone, id)
		return ua.StatusOK
	}
	// A group still in use stays, and so does its connection; the
	// PublishedDataSet of the departing writer is checked all the same.
	shared := false
	if created(it.group) && exists(it.group) {
		if shared = children(it.group); !shared {
			if sc := remove(it.group, "remove group", c.ops.removeGroup); sc != ua.StatusOK {
				return sc
			}
		}
	}
	if !shared && created(it.conn) && exists(it.conn) && !children(it.conn) {
		if sc := remove(it.conn, "remove connection", c.ops.removeConnection); sc != ua.StatusOK {
			return sc
		}
	}
	if it.pds == "" {
		return ua.StatusOK
	}
	pid, ok := rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, it.pds)
	if !ok || !created(pid) {
		return ua.StatusOK
	}
	for _, conn := range rt.Configuration().Connections {
		if conn == nil {
			continue
		}
		for _, g := range conn.WriterGroups {
			if g == nil {
				continue
			}
			if slices.ContainsFunc(g.DataSetWriters, func(w *ua.DataSetWriterDataType) bool { return w != nil && w.DataSetName == it.pds }) {
				return ua.StatusOK
			}
		}
	}
	return remove(pid, "remove PublishedDataSet", c.ops.removePDS)
}

// badStatusOf returns the Bad StatusCode err carries, or Bad_InternalError.
func badStatusOf(err error) ua.StatusCode {
	if sc := pubsub.StatusCodeOf(err); sc.Uint32()&0x80000000 != 0 {
		return sc
	}
	return ua.StatusBadInternalError
}
