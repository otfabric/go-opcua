package pubsub

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub/transport"
)

// The JSON Action announcements of a Responder on a broker are encoded
// without the lock of the runtime: its NamespaceArray may call it.
func TestActionAnnouncementsOffLock(t *testing.T) {
	b := mqttbroker.New(mqttbroker.Options{})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	prefix := "offlock"
	queue := ActionRequestTopic(prefix, MappingJSON, "1", "Actions")
	meta := ActionMetaDataTopic(prefix, MappingJSON, "1", "Actions", "CalcWriter")
	rcfg, _ := brokerActionPair(brokerConnection("Responder", b.URL(), uint16(1), MappingJSON), brokerConnection("Requestor", b.URL(), uint16(2), MappingJSON), MappingJSON, queue)
	SetWriterQueue(rcfg.Connections[0].WriterGroups[0].DataSetWriters[0], "", meta)
	r := &reentrancy{}
	p, err := New(rcfg, WithRetryInterval(20*time.Millisecond), WithActionHandler("Calc", 1, addHandler),
		WithNamespaceArray(func() []string { r.check("namespaces"); return nil }))
	require.NoError(t, err)
	r.rt.Store(p)
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	require.Eventually(t, func() bool {
		return b.Retained(meta) != nil && b.Retained(ActionResponderTopic(prefix, MappingJSON, "1")) != nil
	}, 5*time.Second, 5*time.Millisecond)
	require.True(t, r.has("namespaces"))
	require.Zero(t, r.stuck.Load())
}

// sendConn counts what it sends.
type sendConn struct {
	transport.Connection
	sent atomic.Int32
}

func (c *sendConn) Send(context.Context, []byte, transport.PublishOptions) error {
	c.sent.Add(1)
	return nil
}

// A JSON announcement that cannot be encoded is skipped; the next one goes
// out.
func TestActionAnnouncementEncodeFails(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	tc := &sendConn{}
	c := &connection{base: base{name: "c"}}
	p.sendActionAnnouncements(context.Background(), c, 0, []actionAnnouncement{
		{json: func([]string) ([]byte, error) { return nil, errors.New("bug") }, writer: "w", tc: tc},
		{json: func([]string) ([]byte, error) { return []byte("{}"), nil }, tc: tc},
	})
	require.Equal(t, int32(1), tc.sent.Load())
	require.Equal(t, uint64(1), c.ctr.DiscoveryResponsesSent)
}
