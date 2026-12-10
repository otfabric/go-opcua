// SPDX-License-Identifier: MIT

package remote_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uamethod"
)

// wire relays TCP connections and records what the client sends.
type wire struct {
	mu   sync.Mutex
	sent bytes.Buffer
}

func (w *wire) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sent.Write(b)
}

func (w *wire) has(s string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Contains(w.sent.Bytes(), []byte(s))
}

// newWire returns a relay to the server of endpoint, and its endpoint.
func newWire(t *testing.T, endpoint string) (*wire, string) {
	t.Helper()
	u, err := url.Parse(endpoint)
	require.NoError(t, err)
	l, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	w := &wire{}
	var wg sync.WaitGroup
	cleanup.Register(t, func() { _ = l.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", u.Host)
			if err != nil {
				_ = in.Close()
				return
			}
			// Recorded before it is forwarded: the server answers, and the
			// test reads the record, only after the bytes are in it.
			wg.Go(func() { _, _ = io.Copy(io.MultiWriter(w, out), in); _ = out.Close() })
			wg.Go(func() { _, _ = io.Copy(in, out); _ = in.Close() })
		}
	})
	return w, fmt.Sprintf("opc.tcp://localhost:%d", l.Addr().(*net.TCPAddr).Port)
}

// TestCredentialsStayLocal: a configuration with the password of a broker does not
// leave the client over a channel that is not encrypted: not one byte of it is on
// the wire, as a refusal of the server would be too late. What has no credential goes.
func TestCredentialsStayLocal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, endpoint := testutil.NewTestServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(nil))
	const secret = "hunter2-of-the-broker"
	password := []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "Password"}, Value: ua.MustVariant(secret)}}
	conn := func(name string) *ua.PubSubConnectionDataType {
		return pubsub.UDPConnection(name, udpURL(t), uint16(3))
	}
	wg, rg := pubsub.WriterGroup("w", 1, time.Hour), pubsub.ReaderGroup("r")
	wg.GroupProperties, rg.GroupProperties = password, password
	dw, dr := pubsub.DataSetWriter("dw", 1, ""), pubsub.DataSetReader("dr", uint16(1), 1, 1, nil)
	dw.DataSetWriterProperties, dr.DataSetReaderProperties = password, password
	inURL, inProperties := conn("c"), conn("c")
	inURL.Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: "mqtt://user:" + secret + "@broker:1883"})
	inProperties.ConnectionProperties = password
	helpers := func(c *opcua.Client, n *ua.NodeID) map[string]func() error {
		r := remote.New(c)
		return map[string]func() error{
			"AddConnection":          func() error { _, err := r.AddConnection(ctx, inProperties); return err },
			"AddConnection, URL":     func() error { _, err := r.AddConnection(ctx, inURL); return err },
			"AddConnection, group":   func() error { _, err := r.AddConnection(ctx, pubsub.AttachWriterGroups(conn("c"), wg)); return err },
			"AddWriterGroup":         func() error { _, err := r.AddWriterGroup(ctx, n, wg); return err },
			"AddReaderGroup":         func() error { _, err := r.AddReaderGroup(ctx, n, rg); return err },
			"AddReaderGroup, reader": func() error { _, err := r.AddReaderGroup(ctx, n, pubsub.ReaderGroup("r", dr)); return err },
			"AddDataSetWriter":       func() error { _, err := r.AddDataSetWriter(ctx, n, dw); return err },
			"AddDataSetReader":       func() error { _, err := r.AddDataSetReader(ctx, n, dr); return err },
			"UpdateConfiguration": func() error {
				_, err := r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{inProperties}}, nil, true)
				return err
			},
			"UpdateConfiguration top": func() error {
				_, err := r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{ConfigurationProperties: password}, nil, true)
				return err
			},
			"uamethod": func() error {
				_, err := uamethod.CallPublishSubscribeTypeAddConnection(ctx, c, remote.PublishSubscribe, nil, &uamethod.PublishSubscribeTypeAddConnectionInput{Configuration: inProperties})
				return err
			},
			"uamethod UpdateCredential": func() error {
				return uamethod.CallKeyCredentialConfigurationTypeUpdateCredential(ctx, c, n, nil, &uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput{CredentialSecret: []byte(secret)})
			},
			"uamethod SetSecurityKeys": func() error {
				return uamethod.CallPublishSubscribeTypeSetSecurityKeys(ctx, c, n, nil, &uamethod.PublishSubscribeTypeSetSecurityKeysInput{CurrentKey: []byte(secret)})
			},
		}
	}

	w, relay := newWire(t, endpoint)
	c := testutil.NewTestClient(t, relay)
	require.False(t, c.ChannelEncrypted())
	parent, err := remote.New(c).AddConnection(ctx, conn("seen-on-the-wire"))
	require.NoError(t, err)
	require.True(t, w.has("seen-on-the-wire"), "the relay records")
	before := srv.PubSub().Configuration()
	for name, do := range helpers(c, parent) {
		err := do()
		require.ErrorIs(t, err, uamethod.ErrNotEncrypted, name)
		require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient, name)
		require.ErrorContains(t, err, "was not called", name)
		require.ErrorContains(t, err, "connect to a SignAndEncrypt endpoint", name)
		require.NotContains(t, err.Error(), secret, name)
	}
	require.False(t, w.has(secret))
	require.Equal(t, before, srv.PubSub().Configuration())

	// Over an encrypted one they are sent.
	w, relay = newWire(t, endpoint)
	c = testutil.NewTestClientWithACK(t, relay, uacp.DefaultClientACK, testutil.EncryptedClient(t, endpoint)...)
	require.True(t, c.ChannelEncrypted())
	for name, do := range helpers(c, parent) {
		require.NotErrorIs(t, do(), uamethod.ErrNotEncrypted, name)
	}
	require.False(t, w.has(secret))
	names := map[string]bool{}
	for _, i := range srv.PubSub().Components() {
		names[i.Name] = true
	}
	require.True(t, names["c"])
	require.NoError(t, c.Close(ctx))
	require.False(t, c.ChannelEncrypted(), "no channel")
}
