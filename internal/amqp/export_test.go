package amqp

// HasSender reports whether c holds a sender link for address: a sender
// the broker detached is dropped when the client reads the detach.
func HasSender(c *Client, address string, settled bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.senders[senderKey{address: address, settled: settled}] != nil
}
