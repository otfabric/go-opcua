// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// TestClientTimestampsFromHostClock: the time of the client is the clock of
// the operating system (docs/client-guide.md, Time synchronization; the
// ConformanceUnits Time Sync - Support and Time Sync – OS based support of
// OPC 10000-7): the Timestamp of the RequestHeader of every request ("The
// time the Client sent the request", OPC 10000-4 §7.33) is that of time.Now.
func TestClientTimestampsFromHostClock(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var stamps []time.Time
	read := func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		req := r.(*ua.ReadRequest)
		mu.Lock()
		stamps = append(stamps, req.RequestHeader.Timestamp)
		mu.Unlock()
		res := &ua.ReadResponse{ResponseHeader: okHeader(req)}
		for range req.NodesToRead {
			res.Results = append(res.Results, valueDV(int32(1)))
		}
		return res, nil
	}
	_, url := newScriptedServer(t, map[uint16]server.Handler{id.ReadRequestEncodingDefaultBinary: read})
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())

	before := time.Now()
	for range 3 {
		_, err := c.ReadValue(context.Background(), ua.NewStringNodeID(1, "v"))
		require.NoError(t, err)
	}
	after := time.Now()
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, stamps, 3)
	for i, ts := range stamps {
		require.False(t, ts.Before(before) || ts.After(after), "%d: %v not within [%v, %v]", i, ts, before, after)
	}
}
