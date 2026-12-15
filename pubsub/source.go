// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// DefaultDataSourceTimeout is how long a read of the DataSource may take
// without [WithDataSourceTimeout].
const DefaultDataSourceTimeout = 10 * time.Second

// errSourceDeadline is the cause of the end of the context of a read at its
// deadline.
var errSourceDeadline = errors.New("pubsub: data source deadline")

// sampled is what a publish cycle read for a writer before it takes pubMu.
type sampled struct {
	items []*ua.PublishedVariableDataType
	vals  []*ua.DataValue
}

// presample reads the values of the writers of a group that publish
// PublishedDataItems, before the cycle takes pubMu: a slow DataSource does
// not hold up the cycles serialised with it. The reads of a cycle share one
// deadline (WithDataSourceTimeout); a cycle with a read that did not return
// in time, or that found one still running, is counted once in
// Counters.DataSourceTimeouts.
func (p *PubSub) presample(ctx context.Context, g *writerGroup, gen uint64) map[*dataSetWriter]sampled {
	var ws []*dataSetWriter
	var items [][]*ua.PublishedVariableDataType
	p.withLock(func() {
		if g.gen != gen || g.held {
			return
		}
		for _, w := range g.writers {
			if it := sampledItems(w); it != nil {
				ws, items = append(ws, w), append(items, it)
			}
		}
	})
	out := make(map[*dataSetWriter]sampled, len(ws))
	if len(ws) == 0 {
		return out
	}
	ctx, cancel := context.WithTimeoutCause(ctx, p.dataSourceTimeout(), errSourceDeadline)
	defer cancel()
	late := false
	for i, w := range ws {
		vals, l := p.sample(ctx, g, items[i])
		late = late || l
		out[w] = sampled{items: items[i], vals: vals}
	}
	warn := false
	p.withLock(func() {
		if late {
			g.ctr.DataSourceTimeouts++
		}
		warn = late && !g.sourceLate
		g.sourceLate = late
	})
	if warn {
		p.log.Warn("pubsub: DataSource did not return in time, the fields are Bad", "group", g.name, "timeout", p.dataSourceTimeout())
	}
	return out
}

// sampledItems returns the PublishedDataItems a cycle samples for w, nil for
// none. p.mu is held.
func sampledItems(w *dataSetWriter) []*ua.PublishedVariableDataType {
	if !w.running || w.state != ua.PubSubStateOperational || w.isAction() || w.pds == nil || len(w.pds.items) == 0 {
		return nil
	}
	return w.pds.items
}

// sameItems reports whether a and b are the same PublishedDataItems.
func sameItems(a, b []*ua.PublishedVariableDataType) bool {
	return len(a) == len(b) && &a[0] == &b[0]
}

// readSource reads items from the DataSource on a goroutine of its own,
// until ctx (with the deadline of the cycle) ends; a read of the group that
// still runs (of a cycle that ended) is waited for first. A read that does
// not end in time yields no values and late: the fields are Bad (BadNoData)
// or have their SubstituteValues. The goroutine of a read that ignores its
// context is not waited for by Close; it ends when the read returns.
func (p *PubSub) readSource(ctx context.Context, g *writerGroup, items []*ua.PublishedVariableDataType) (vals []*ua.DataValue, late bool) {
	ds := p.opts.dataSource
	for {
		var running chan struct{}
		p.withLock(func() {
			running = g.sourceRead
			if running == nil {
				g.sourceRead = make(chan struct{})
			}
		})
		if running == nil {
			break
		}
		select {
		case <-running:
		case <-ctx.Done():
			return nil, context.Cause(ctx) == errSourceDeadline //nolint:errorlint // the cause is ours
		}
	}
	done := make(chan []*ua.DataValue, 1)
	go func() {
		var vals []*ua.DataValue
		defer func() {
			// Before the result: a cycle that has it finds the group free.
			p.withLock(func() {
				close(g.sourceRead)
				g.sourceRead = nil
			})
			done <- vals
		}()
		// A DataSource that panics or ends this goroutine yields no values.
		p.protect("DataSource", func() { vals = ds.ReadPublishedData(ctx, items) })
	}()
	select {
	case vals := <-done:
		return vals, false
	case <-ctx.Done():
		return nil, context.Cause(ctx) == errSourceDeadline //nolint:errorlint // the cause is ours
	}
}

func (p *PubSub) dataSourceTimeout() time.Duration {
	if d := p.opts.dataSourceTimeout; d > 0 {
		return d
	}
	return DefaultDataSourceTimeout
}
