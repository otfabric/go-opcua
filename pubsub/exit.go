// SPDX-License-Identifier: MIT

package pubsub

import (
	"time"

	"github.com/otfabric/go-opcua/pubsub/transport"
)

// Application code that calls runtime.Goexit ends the goroutine of the
// runtime that called it, and recover does not see it (protect counts it).
// The goroutines of the runtime recover what depends on them:
//
//   - a goroutine of a connection (its transport, the handler of its
//     messages, its subscriptions, its readers' keys, its Action responses)
//     stops the connection: it is in Error (ErrCallbackExited) for the
//     RetryInterval and then starts again with a new transport, so that it
//     neither stays Operational without receiving nor holds what it was
//     doing;
//   - the goroutine of a writer group does the same for the group;
//   - an ActionHandler is answered Bad_InternalError and its exchange ends
//     (startAction);
//   - the processing of a reader's DataSets goes on (processingTimer).
//
// A goroutine that only sends a message, or a timer, ends with it: what it
// would have done next is done by the next one.

// connectionExited stops a connection whose goroutine of run gen ended
// without returning and starts it again after the RetryInterval.
func (p *PubSub) connectionExited(c *connection, gen uint64) {
	p.lock()
	defer p.unlock()
	if c.gen != gen || c.cancel == nil || c.exited {
		return // stopped or started again meanwhile
	}
	p.log.Error("pubsub: connection stopped: application code ended one of its goroutines", "connection", c.name,
		"retry_in", p.opts.retryInterval)
	c.exited = true
	p.reconcileLocked()
	time.AfterFunc(p.opts.retryInterval, func() {
		p.lock()
		defer p.unlock()
		if c.exited {
			c.exited = false
			p.reconcileLocked()
		}
	})
}

// writerGroupExited stops a writer group whose goroutine of run gen ended
// without returning and starts it again after the RetryInterval.
func (p *PubSub) writerGroupExited(g *writerGroup, gen uint64) {
	p.lock()
	defer p.unlock()
	if g.gen != gen || g.cancel == nil || g.exited {
		return
	}
	p.log.Error("pubsub: writer group stopped: application code ended its goroutine", "writer_group", g.name,
		"retry_in", p.opts.retryInterval)
	g.exited = true
	p.reconcileLocked()
	time.AfterFunc(p.opts.retryInterval, func() {
		p.lock()
		defer p.unlock()
		if g.exited {
			g.exited = false
			p.reconcileLocked()
		}
	})
}

// connectionHandler is the handler of the messages a transport of the
// connection c (run gen) receives: h, which stops the connection if the
// application code it calls ends the goroutine of the transport.
func (p *PubSub) connectionHandler(c *connection, gen uint64, h transport.Handler) transport.Handler {
	return func(m *transport.Message) {
		returned := false
		defer func() {
			if !returned {
				p.connectionExited(c, gen)
			}
		}()
		h(m)
		returned = true
	}
}

// guardConnection is deferred by a goroutine of the connection c (run gen):
// see exitGuard.
func (p *PubSub) guardConnection(returned *bool, c *connection, gen uint64) {
	if !*returned {
		p.connectionExited(c, gen)
	}
}
