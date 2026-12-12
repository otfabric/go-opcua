// SPDX-License-Identifier: MIT

package pubsub

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	imqtt "github.com/otfabric/go-opcua/internal/mqtt"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// silentBroker accepts MQTT 5.0 clients and their subscriptions, and calls
// subscribed with the connection once it has n of them, counted by topic: a
// SUBSCRIBE may carry several. It answers nothing else.
func silentBroker(t *testing.T, n int, subscribed func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	cleanup.Register(t, func() {
		_ = l.Close()
		mu.Lock()
		for _, conn := range conns {
			// What the client wrote is not drained: that takes long with
			// the small buffer.
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	serve := func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		_ = conn.(*net.TCPConn).SetReadBuffer(4096)
		br := bufio.NewReader(conn)
		write := func(p imqtt.Packet) {
			b, _ := imqtt.EncodeVersion(p, imqtt.Version5)
			_, _ = conn.Write(b)
		}
		for left := n; ; {
			p, err := imqtt.ReadPacketVersion(br, 0, imqtt.Version5)
			if err != nil {
				return
			}
			switch p := p.(type) {
			case *imqtt.Connect:
				write(&imqtt.Connack{Props: imqtt.Properties{ServerKeepAlive: imqtt.Ptr(uint16(3600))}})
			case *imqtt.Subscribe:
				write(&imqtt.Suback{PacketID: p.PacketID, ReturnCodes: make([]byte, len(p.Topics))})
				had := left
				if left -= len(p.Topics); had > 0 && left <= 0 {
					subscribed(conn)
				}
			}
		}
	}
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Go(func() { serve(conn) })
		}
	})
	return "mqtt://" + l.Addr().String()
}

// TestCloseWithSilentMQTTBroker: Close does not wait for a broker that neither
// reads nor answers.
func TestCloseWithSilentMQTTBroker(t *testing.T) {
	t.Parallel()
	const topics = 5
	for _, link := range []bool{false, true} {
		for _, reads := range []bool{false, true} {
			t.Run(fmt.Sprintf("link=%v/reads=%v", link, reads), func(t *testing.T) {
				t.Parallel()
				ready, end := make(chan struct{}), make(chan struct{})
				defer close(end)
				url := silentBroker(t, topics, func(net.Conn) {
					close(ready)
					if !reads {
						<-end
					}
				})
				rg := ReaderGroup("rg")
				for i := range topics {
					r := SetReaderQueue(DataSetReader(fmt.Sprint("r", i), uint16(1), 1, uint16(i+1), nil), fmt.Sprint("t", i), "")
					if link {
						r.TransportSettings = readerQueue(fmt.Sprint("t", i), "", "res")
					}
					rg.DataSetReaders = append(rg.DataSetReaders, r)
				}
				c := SetMQTTVersion(MQTTConnection("c", url, uint16(7), MappingUADP), MQTTVersion5)
				w := SetWriterQueue(DataSetWriter("w", 1, "pds"), "out", "")
				if link {
					w.TransportSettings = writerQueue("out", "", "res")
				}
				// Small messages until the readers subscribed: large ones would
				// queue their subscriptions behind them on a shared connection.
				ds := NewMemoryDataSource()
				require.NoError(t, ds.Set(nodeA, make([]byte, 1)))
				p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDByteString))},
					AttachWriterGroups(AttachReaderGroups(c, rg), WriterGroup("wg", 1, 10*time.Millisecond, w))),
					WithDataSource(ds), WithKeyCredentials(func(res string) []KeyCredential {
						return []KeyCredential{{ResourceURI: res, ProfileURI: ProfileMQTTUserName, EndpointURLs: []string{url}, CredentialID: "u", Secret: "s"}}
					}))
				require.NoError(t, err)
				require.NoError(t, p.Start(context.Background()))
				select {
				case <-ready:
				case <-time.After(20 * time.Second):
					t.Fatal("not subscribed")
				}
				// The messages fill the buffers of the connection, and the next one blocks.
				require.NoError(t, ds.Set(nodeA, make([]byte, 512<<10)))
				time.Sleep(time.Second)
				closed := make(chan error, 1)
				start := time.Now()
				go func() { closed <- p.Close() }()
				select {
				case err := <-closed:
					require.NoError(t, err)
					t.Log(time.Since(start))
				case <-time.After(15 * time.Second):
					t.Fatal("Close did not return")
				}
			})
		}
	}
}
