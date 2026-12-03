// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// monitor reads the Status of the established endpoints every Interval
// (§10.20: ConnectionState from the ConnectionEndpoint Status; §6.7.3.2
// leaves supervision to the CM). Library interpretation: the monitor polls
// with Read; it does not subscribe.
func (m *Manager) monitor() {
	defer m.wg.Done()
	iv := m.opts.Monitor.Interval
	if iv <= 0 {
		iv = time.Second
	}
	tk := time.NewTicker(iv)
	defer tk.Stop()
	for {
		select {
		case <-m.monitorStop:
			return
		case <-tk.C:
			m.monitorOnce(m.ctx)
		}
	}
}

// monitorOnce starts to read the Status of every closable endpoint once, those
// of one server one after the other and those of several servers at the same
// time: a server that does not answer delays its own endpoints alone. It is left
// out while the reads started before are in progress, so that there is one
// goroutine for a ServerAddress at most.
func (m *Manager) monitorOnce(ctx context.Context) {
	m.mu.Lock()
	sets := make([]*set, 0, len(m.sets))
	for _, s := range m.sets {
		sets = append(sets, s)
	}
	m.mu.Unlock()
	by := map[ServerAddress][]*set{}
	for _, s := range sets {
		s.mu.Lock()
		seen := map[ServerAddress]bool{}
		for _, r := range s.records {
			if !seen[r.addr] {
				seen[r.addr] = true
				by[r.addr] = append(by[r.addr], s)
			}
		}
		s.mu.Unlock()
	}
	m.monitorMu.Lock()
	defer m.monitorMu.Unlock()
	for addr, sets := range by {
		if m.monitored[addr] {
			continue
		}
		if m.monitored == nil {
			m.monitored = map[ServerAddress]bool{}
		}
		m.monitored[addr] = true
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			// Deferred, so that the server is monitored again also when an
			// Observer ended this goroutine (runtime.Goexit).
			defer func() {
				m.monitorMu.Lock()
				defer m.monitorMu.Unlock()
				delete(m.monitored, addr)
			}()
			for _, s := range sets {
				m.monitorSet(ctx, s, addr)
			}
		}()
	}
}

// monitorSet reads the Status of the closable endpoints of s on addr.
func (m *Manager) monitorSet(ctx context.Context, s *set, addr ServerAddress) {
	s.mu.Lock()
	if s.current != nil || s.removed {
		s.mu.Unlock()
		return
	}
	runs := s.runs
	var recs []*record
	read := map[*record]*record{} // the records as they are read
	for _, r := range s.records {
		if r.addr == addr && r.Class.MayClose() && r.NodeID != nil {
			recs = append(recs, r)
			cp := *r
			read[r] = &cp
		}
	}
	s.mu.Unlock()
	gone := false
	for _, r := range recs {
		status := m.readStatus
		if m.statusOf != nil {
			status = m.statusOf
		}
		st, ok, err := status(ctx, read[r])
		if err != nil {
			continue // not reachable: keep the last Status
		}
		if m.monitorFound(s, r, runs, st, ok) {
			gone = true
		}
	}
	if !gone {
		return
	}
	s.mu.Lock()
	var action *uafx.FxProcess
	if m.opts.Monitor.Reestablish && s.lastEstablish != nil && s.state != StateProcessing && s.runs == runs {
		a := *s.lastEstablish
		action = &a
	}
	key := SetKey{}
	if s.cfg != nil {
		key = s.cfg.Key()
	}
	s.mu.Unlock()
	if action != nil {
		m.start(key, *action, true)
	}
}

// monitorFound records and reports the Status st of the record r of s, read
// since runs; not ok removes the record, and monitorFound returns true. The
// findings on the servers of one set are reported one after the other, so that a
// change of state follows the one before.
func (m *Manager) monitorFound(s *set, r *record, runs uint64, st uafx.ConnectionEndpointStatus, ok bool) (gone bool) {
	s.monitorMu.Lock()
	defer s.monitorMu.Unlock()
	s.mu.Lock()
	// The record may have changed while the Status was read: a run may have
	// started (and even ended: the Status may predate what it did), or replaced
	// or removed it. Its fields are read only under s.mu, and a run owns the set
	// while it runs.
	k := recordKey(r.addr, r.FunctionalEntity, r.Name)
	if s.records[k] != r || s.current != nil || s.removed || s.runs != runs {
		s.mu.Unlock()
		return false
	}
	cp := r.EndpointRecord
	if !ok {
		delete(s.records, k)
	} else {
		r.state, r.monitored = st, true
	}
	key := cp.Set
	s.mu.Unlock()
	ev := Event{Kind: EventMonitor, Set: key, Record: &cp, Status: ua.StatusGood}
	if !ok {
		ev.Status, ev.Err, ev.Closed = ua.StatusBadNodeIDUnknown, ua.StatusBadNodeIDUnknown, true
	}
	m.observe(ev)
	return !ok
}

// readStatus reads the Status of the endpoint of r; ok is false when the
// endpoint no longer exists.
func (m *Manager) readStatus(ctx context.Context, r *record) (st uafx.ConnectionEndpointStatus, ok bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, m.opts.CallTimeout)
	defer cancel()
	sess, err := m.pool.get(cctx, r.addr)
	if err != nil {
		return 0, false, err
	}
	t := &target{addr: r.addr, sess: sess, cache: m.res.of(r.addr)}
	if err := t.open(cctx); err != nil {
		m.pool.drop(cctx, r.addr, sess)
		return 0, false, err
	}
	acNS, err := t.acNamespace()
	if err != nil {
		return 0, false, err
	}
	n := r.NodeID
	if len(r.nsa) > 0 {
		// Where the endpoint is now, when the NamespaceArray changed.
		if n, err = current(qualify(n, r.nsa), t); err != nil {
			return 0, false, err
		}
	}
	refs, err := t.children(cctx, n)
	if err != nil {
		if StatusOf(err) == ua.StatusBadNodeIDUnknown {
			return 0, false, nil
		}
		return 0, false, err
	}
	if n = child(refs, acNS, "Status"); n == nil {
		return 0, false, nil
	}
	res, err := sess.Read(cctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: n, AttributeID: ua.AttributeIDValue}}})
	if err != nil {
		return 0, false, err
	}
	if len(res.Results) != 1 || res.Results[0] == nil {
		return 0, false, ua.StatusBadUnexpectedError
	}
	if res.Results[0].Status == ua.StatusBadNodeIDUnknown {
		return 0, false, nil
	}
	switch v := dvValue(res.Results[0]).(type) {
	case int32:
		return uafx.ConnectionEndpointStatus(v), true, nil
	case uafx.ConnectionEndpointStatus:
		return v, true, nil
	}
	return 0, false, ua.StatusBadTypeMismatch
}

// stateChanges returns the changes of the ConnectionState since the last
// Event that e can be about, and takes them as reported.
func (m *Manager) stateChanges(e Event) []ConnectionStateChange {
	if m.opts.Monitor == nil || e.Record == nil && e.Kind != EventTransition {
		return nil
	}
	s := m.lookup(e.Set)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ConnectionStateChange
	for _, cn := range s.cfg.conns {
		if e.Record != nil && e.Record.Endpoint.Connection != cn.name {
			continue
		}
		from, ok := s.states[cn.name]
		if !ok {
			from = uafx.ConnectionNotEstablished
		}
		to := s.connectionState(cn, true)
		if to == from {
			continue
		}
		if s.states == nil {
			s.states = map[string]uafx.ConnectionState{}
		}
		s.states[cn.name] = to
		out = append(out, ConnectionStateChange{Connection: cn.name, From: from, To: to})
	}
	return out
}
