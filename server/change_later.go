// SPDX-License-Identifier: MIT

package server

import (
	"sync"

	"github.com/otfabric/go-opcua/ua"
)

// laterChanges holds the changes of the Nodes of the server that are
// announced later (notifyLater), each Node once, in the order they came.
type laterChanges struct {
	mu      sync.Mutex
	pending []*ua.NodeID
	keys    map[string]bool
	// running tells that a goroutine announces pending; closed that the
	// server closed, and no change is announced any more.
	running, closed bool
}

// isClosed reports whether the server closed.
func (c *laterChanges) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// close drops the pending changes and announces none any more: Close does
// not wait for an announcement that runs.
func (c *laterChanges) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.pending = nil
	clear(c.keys)
}

// notifyLater announces the change of n as ChangeNotification does, on
// another goroutine: the server calls it where it may hold a lock, so that
// the samples of the MonitoredItems, which call the AccessController, the
// NameSpaces and the value functions of the application, are taken without
// it. A change of n that is not announced yet is announced once, with the
// value n has then. Before Start there are no MonitoredItems, and nothing
// is announced.
func (s *Server) notifyLater(n *ua.NodeID) {
	if n == nil || s.monitoredItems() == nil {
		return
	}
	c := &s.laterChanges
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if k := n.String(); !c.keys[k] {
		if c.keys == nil {
			c.keys = make(map[string]bool)
		}
		c.keys[k] = true
		c.pending = append(c.pending, n)
	}
	if !c.running {
		c.running = true
		go s.announceChanges()
	}
}

// announceChanges announces the pending changes until none is left.
func (s *Server) announceChanges() {
	c := &s.laterChanges
	for {
		c.mu.Lock()
		nodes := c.pending
		c.pending = nil
		clear(c.keys)
		c.running = len(nodes) > 0
		c.mu.Unlock()
		if len(nodes) == 0 {
			return
		}
		for i, n := range nodes {
			if c.isClosed() {
				break
			}
			s.announceChange(n, nodes[i+1:])
		}
	}
}

// announceChange is ChangeNotification of n that survives a panic of the
// application. When the application ends the goroutine (runtime.Goexit),
// another goroutine announces the changes left: rest, then those pending.
func (s *Server) announceChange(n *ua.NodeID, rest []*ua.NodeID) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "announcing the change of a Node", r)
		} else if !returned {
			s.handOverAnnouncer(rest)
		}
	}()
	s.ChangeNotification(n)
	returned = true
}

// handOverAnnouncer lets another goroutine announce rest and the pending
// changes, as the one that did ends.
func (s *Server) handOverAnnouncer(rest []*ua.NodeID) {
	c := &s.laterChanges
	c.mu.Lock()
	defer c.mu.Unlock()
	var first []*ua.NodeID
	if c.closed {
		rest = nil
	}
	for _, n := range rest {
		// keys was made by the notifyLater that started the announcer.
		if k := n.String(); !c.keys[k] {
			c.keys[k] = true
			first = append(first, n)
		}
	}
	c.pending = append(first, c.pending...)
	c.running = len(c.pending) > 0
	if c.running {
		go s.announceChanges()
	}
}
