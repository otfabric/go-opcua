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
// not hold up the cycles serialised with it.
func (p *PubSub) presample(ctx context.Context, g *writerGroup, gen uint64) map[*dataSetWriter]sampled {
	var ws []*dataSetWriter
	var items [][]*ua.PublishedVariableDataType
	p.withLock(func() {
		if g.gen != gen {
			return
		}
		for _, w := range g.writers {
			if it := sampledItems(w); it != nil {
				ws, items = append(ws, w), append(items, it)
			}
		}
	})
	out := make(map[*dataSetWriter]sampled, len(ws))
	for i, w := range ws {
		out[w] = sampled{items: items[i], vals: p.sample(ctx, g, items[i])}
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

// readSource reads items from the DataSource on a goroutine of its own, with
// a deadline (WithDataSourceTimeout). A read that does not return in time,
// or that a previous one of the group is still running, yields no values:
// the fields are Bad (BadNoData) or have their SubstituteValues. Both are
// counted in Counters.DataSourceTimeouts.
func (p *PubSub) readSource(ctx context.Context, g *writerGroup, items []*ua.PublishedVariableDataType) []*ua.DataValue {
	ds := p.opts.dataSource
	start := false
	p.withLock(func() {
		switch {
		case p.closed:
		case g.sourceBusy:
			g.ctr.DataSourceTimeouts++
		default:
			g.sourceBusy, start = true, true
			p.wg.Add(1)
		}
	})
	if !start {
		return nil
	}
	ctx, cancel := context.WithTimeoutCause(ctx, p.dataSourceTimeout(), errSourceDeadline)
	done := make(chan []*ua.DataValue, 1)
	go func() {
		defer p.wg.Done()
		defer cancel()
		var vals []*ua.DataValue
		defer func() {
			// Before the result: a cycle that has it finds the group free.
			p.withLock(func() { g.sourceBusy = false })
			done <- vals
		}()
		// A DataSource that panics or ends this goroutine yields no values.
		p.protect("DataSource", func() { vals = ds.ReadPublishedData(ctx, items) })
	}()
	select {
	case vals := <-done:
		p.withLock(func() { g.sourceLate = false })
		return vals
	case <-ctx.Done():
	}
	select {
	case vals := <-done:
		p.withLock(func() { g.sourceLate = false })
		return vals
	default:
	}
	if context.Cause(ctx) == errSourceDeadline { //nolint:errorlint // the cause is ours
		warn := false
		p.withLock(func() {
			g.ctr.DataSourceTimeouts++
			warn, g.sourceLate = !g.sourceLate, true
		})
		if warn {
			p.log.Warn("pubsub: DataSource did not return in time, the fields are Bad", "group", g.name, "timeout", p.dataSourceTimeout())
		}
	}
	return nil
}

func (p *PubSub) dataSourceTimeout() time.Duration {
	if d := p.opts.dataSourceTimeout; d > 0 {
		return d
	}
	return DefaultDataSourceTimeout
}
