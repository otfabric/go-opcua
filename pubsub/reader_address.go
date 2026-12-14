// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"time"

	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// receiveAddress is the Address of a DataSetReader, zero for that of its
// PubSubConnection: "If the parameter is set, it overwrites the Address on the
// PubSubConnection" (Part 14 §6.4.1.6.1).
type receiveAddress struct{ url, iface string }

// readerAddressOf returns the Address in the datagram TransportSettings of a
// DataSetReader; path is that of the TransportSettings.
func readerAddressOf(path string, ts *ua.DatagramDataSetReaderTransportDataType) (receiveAddress, error) {
	path += ".Address"
	url, iface, ok, err := networkAddressOf(path, ts.Address)
	if err != nil {
		return receiveAddress{}, err
	}
	if ok && url == "" {
		return receiveAddress{}, configErr(path, "must be a NetworkAddressUrlDataType with a Url")
	}
	return receiveAddress{url, iface}, nil
}

// readerAddress returns the Address of a reader of a connection, zero if it is
// that of the connection.
func readerAddress(connURL, connIface string, r *ua.DataSetReaderDataType) receiveAddress {
	ts, ok := eoValue(r.TransportSettings).(*ua.DatagramDataSetReaderTransportDataType)
	if !ok {
		return receiveAddress{}
	}
	at, _ := readerAddressOf("", ts)
	a := udpAddressOf(connURL, connIface)
	if at == (receiveAddress{connURL, connIface}) || (a != "" && a == udpAddressOf(at.url, at.iface)) {
		return receiveAddress{}
	}
	return at
}

// checkReaderAddress checks that the Address of a DataSetReader is one of the
// transport of its connection; path is that of the reader.
func checkReaderAddress(path, connURL, connIface string, r *ua.DataSetReaderDataType) error {
	path += ": TransportSettings.Address"
	at := readerAddress(connURL, connIface, r)
	if at == (receiveAddress{}) {
		return nil
	}
	have, _ := transport.Scheme(connURL)
	want, err := transport.Scheme(at.url)
	if err != nil {
		return configErr(path, "%v", err)
	}
	if have != want {
		return configErr(path, "a %s URL on a %s connection", want, have)
	}
	return checkNotDiscovery(path, at.url)
}

// udpAddresses returns the UDP addresses a connection and its readers receive
// from, "" for others. "A PubSubConnection for UDP shall have a unique Address
// across all PubSubConnections of an OPC UA Application" (Part 14 §7.3.2.1), and
// the DataSetReaders of a multicast address, like the NetworkMessages of a port,
// are those of one PubSubConnection (§7.3.2.2, §7.3.2.3).
func udpAddresses(c *ua.PubSubConnectionDataType) []string {
	url, iface, _ := connectionURL(c)
	out := []string{udpAddressOf(url, iface)}
	for _, g := range c.ReaderGroups {
		for _, r := range g.DataSetReaders {
			at := readerAddress(url, iface, r)
			out = append(out, udpAddressOf(at.url, at.iface))
		}
	}
	return out
}

// receives returns the other connection than but that receives from a UDP
// address, "" if there is none. p.mu is held.
func (p *PubSub) receives(addr string, but *connection) string {
	if addr == "" {
		return ""
	}
	for _, c := range p.conns {
		if c == but {
			continue
		}
		if udpAddressOf(c.url, c.iface) == addr {
			return c.name
		}
		for _, g := range c.rgs {
			for _, r := range g.readers {
				if udpAddressOf(r.at.url, r.at.iface) == addr {
					return c.name
				}
			}
		}
	}
	return ""
}

// addressReceiver receives from the Address of the DataSetReaders of a
// connection, or from their queues with the credentials auth.
type addressReceiver struct {
	at     receiveAddress
	auth   brokerAuth
	cancel context.CancelFunc
	// err is why the address is not open, guarded by PubSub.mu.
	err   error
	reasm *uadp.Reassembler
}

// receiveError is why the Address of a reader, or the transport of its queues,
// is not open. p.mu is held.
func (r *dataSetReader) receiveError() error {
	if _, err := r.group.conn.linkState(r.auth); err != nil {
		return err
	}
	if rc := r.group.conn.receivers[r.at]; rc != nil {
		return rc.err
	}
	return nil
}

// updateReceivers opens the addresses of the enabled readers of a running
// connection and closes the others. p.mu is held.
func (p *PubSub) updateReceivers(c *connection) {
	want := map[receiveAddress]bool{}
	for _, g := range c.rgs {
		for _, r := range g.readers {
			if r.at != (receiveAddress{}) && r.enabled && c.tc != nil && g.state == ua.PubSubStateOperational {
				want[r.at] = true
			}
		}
	}
	for at, rc := range c.receivers {
		if !want[at] {
			rc.cancel()
			delete(c.receivers, at)
		}
	}
	for at := range want {
		if c.receivers[at] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(p.ctx)
		rc := &addressReceiver{at: at, cancel: cancel, reasm: uadp.NewReassembler(p.opts.reassembly)}
		if c.receivers == nil {
			c.receivers = map[receiveAddress]*addressReceiver{}
		}
		c.receivers[at] = rc
		p.wg.Add(1)
		go p.runReceiver(ctx, c, c.gen, rc)
	}
}

// stopReceivers closes the addresses of the readers. p.mu is held.
func (c *connection) stopReceivers() {
	for _, rc := range c.receivers {
		rc.cancel()
	}
	c.receivers = nil
}

// runReceiver opens the address of a receiver, retrying while that fails, until
// ctx ends.
func (p *PubSub) runReceiver(ctx context.Context, c *connection, gen uint64, rc *addressReceiver) {
	defer p.wg.Done()
	returned := false
	defer p.guardConnection(&returned, c, gen)
	p.runReceiverLoop(ctx, c, gen, rc)
	returned = true
}

func (p *PubSub) runReceiverLoop(ctx context.Context, c *connection, gen uint64, rc *addressReceiver) {
	retry := time.NewTicker(p.opts.retryInterval)
	defer retry.Stop()
	for {
		stop, err := p.openReceiver(ctx, c, gen, rc)
		if err == nil {
			// Also when application code that reconciling calls ends
			// the goroutine.
			defer stop()
		}
		p.withLock(func() {
			if ctx.Err() == nil {
				rc.err = err
				p.reconcileLocked()
			}
		})
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
		}
	}
	expire := time.NewTicker(p.reassemblyTimeout())
	defer expire.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-expire.C:
			n := rc.reasm.Expire(now)
			p.lock()
			c.ctr.ChunksDiscarded += uint64(n)
			p.unlock()
		}
	}
}

// openReceiver opens and subscribes to the address of a receiver. The returned
// function closes it.
func (p *PubSub) openReceiver(ctx context.Context, c *connection, gen uint64, rc *addressReceiver) (stop func(), err error) {
	var cc *ua.PubSubConnectionDataType
	var url, iface string
	p.withLock(func() { cc, url, iface = c.hookConfig(), rc.at.url, rc.at.iface })
	// A receiver stopped meanwhile fails to open with the ctx it ended.
	cfg, err := p.transportConfig(cc, url, iface)
	cfg.URL, cfg.ListenAddress = url, ""
	var tc transport.Connection
	if err == nil {
		tc, err = p.open(ctx, cfg)
	}
	if err != nil {
		return nil, err
	}
	unsub, err := tc.Subscribe(ctx, "", 0, p.connectionHandler(c, gen, func(m *transport.Message) { p.receiveOn(c, gen, m, atAddress, rc) }))
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	return func() {
		_ = unsub()
		_ = tc.Close()
	}, nil
}
