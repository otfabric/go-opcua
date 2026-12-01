// SPDX-License-Identifier: MIT

package mqtt

// ConnectErrorFatal exposes ConnectError.fatal to the external tests.
func ConnectErrorFatal(e *ConnectError) bool { return e.fatal() }

// InflightCount returns the number of unfinished QoS 1 and 2 publications.
func InflightCount(c *Client) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.inflight)
}

// NoteStaleGrant is the grant of a QoS on a connection before that of c.
func NoteStaleGrant(c *Client, filter string, requested, granted byte) {
	c.noteGrant(&link{}, TopicFilter{Filter: filter, QoS: requested}, granted)
}
