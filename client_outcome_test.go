// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// change is a service that changes something at the server.
type change struct {
	name   string
	typeID uint16
	answer func(ua.Request) ua.Response
	call   func(context.Context, *opcua.Client) error
}

func changes() []change {
	node := ua.NewStringNodeID(1, "n")
	return []change{
		{"Write", id.WriteRequestEncodingDefaultBinary,
			func(r ua.Request) ua.Response {
				return &ua.WriteResponse{ResponseHeader: okHeader(r), Results: []ua.StatusCode{ua.StatusOK}}
			},
			func(ctx context.Context, c *opcua.Client) error {
				_, err := c.WriteNodeValue(ctx, node, int32(1))
				return err
			}},
		{"Call", id.CallRequestEncodingDefaultBinary,
			func(r ua.Request) ua.Response {
				return &ua.CallResponse{ResponseHeader: okHeader(r), Results: []*ua.CallMethodResult{{}}}
			},
			func(ctx context.Context, c *opcua.Client) error {
				_, err := c.CallMethod(ctx, node, node)
				return err
			}},
		{"HistoryUpdate", id.HistoryUpdateRequestEncodingDefaultBinary,
			func(r ua.Request) ua.Response {
				return &ua.HistoryUpdateResponse{ResponseHeader: okHeader(r), Results: []*ua.HistoryUpdateResult{{}}}
			},
			func(ctx context.Context, c *opcua.Client) error {
				_, err := c.HistoryUpdateData(ctx, &ua.UpdateDataDetails{NodeID: node, PerformInsertReplace: ua.PerformUpdateTypeInsert})
				return err
			}},
		{"AddNodes", id.AddNodesRequestEncodingDefaultBinary,
			func(r ua.Request) ua.Response {
				return &ua.AddNodesResponse{ResponseHeader: okHeader(r), Results: []*ua.AddNodesResult{{}}}
			},
			func(ctx context.Context, c *opcua.Client) error {
				_, err := c.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{RequestedNewNodeID: ua.NewExpandedNodeID(node, "", 0)}}})
				return err
			}},
	}
}

// retryAlways retries every failure, timeouts included, until stop is called.
// The test calls it before the client is closed: its CloseSession is a request
// as any other.
func retryAlways() (opt opcua.Option, stop func()) {
	var stopped atomic.Bool
	return opcua.WithRetryPolicy(retryFunc(func(int, error) (bool, time.Duration) {
		return !stopped.Load(), 5 * time.Millisecond
	})), func() { stopped.Store(true) }
}

// TestOutcome_ConnectionLost: the connection is lost after the server carried
// out the request and before the client has the answer. The request is carried
// out once, with a RetryPolicy too, and its error says that the outcome is
// unknown. With RetryUnknownOutcome it is sent again.
func TestOutcome_ConnectionLost(t *testing.T) {
	t.Parallel()
	for _, ch := range changes() {
		for _, tt := range []struct {
			name            string
			policy, unknown bool
			want            int32
		}{
			{"no policy", false, false, 1},
			{"policy", true, false, 1},
			{"policy for unknown outcomes", true, true, 2},
		} {
			t.Run(ch.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				var ran atomic.Int32
				proxy := testutil.NewChaosProxy(t, "", 1)
				proxy.SetBackend(newProxiedServer(t, proxy, map[uint16]server.Handler{
					ch.typeID: respond(func(r ua.Request) ua.Response {
						if ran.Add(1) == 1 {
							proxy.DropAll()
						}
						return ch.answer(r)
					}),
				}))
				opts := []opcua.Option{opcua.AutoReconnect(true), opcua.ReconnectInterval(10 * time.Millisecond), opcua.RetryUnknownOutcome(tt.unknown)}
				if tt.policy {
					retry, stop := retryAlways()
					defer stop()
					opts = append(opts, retry)
				}
				c := connectCovClient(t, proxy.EndpointURL(), opts...)
				err := ch.call(context.Background(), c)
				require.Equal(t, tt.want, ran.Load(), "how often the server carried it out")
				if tt.want == 2 {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
				require.ErrorIs(t, err, io.EOF, "the error it had before")
			})
		}
	}
}

// TestOutcome_NoAnswer: the request times out, or its context ends, while the
// server carries it out.
func TestOutcome_NoAnswer(t *testing.T) {
	t.Parallel()
	for _, ch := range changes() {
		t.Run(ch.name, func(t *testing.T) {
			t.Parallel()
			var ran atomic.Int32
			entered, release := make(chan struct{}, 10), make(chan struct{})
			_, url := newScriptedServer(t, map[uint16]server.Handler{
				ch.typeID: respond(func(r ua.Request) ua.Response {
					ran.Add(1)
					entered <- struct{}{}
					<-release
					return ch.answer(r)
				}),
			})
			defer close(release) // the clients are closed after it
			retry, stop := retryAlways()
			defer stop()

			c := connectCovClient(t, url, retry, opcua.SkipNamespaceUpdate())
			ctx, cancel := context.WithCancel(context.Background())
			go func() { <-entered; cancel() }()
			err := ch.call(ctx, c)
			require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
			require.ErrorIs(t, err, context.Canceled)
			require.EqualValues(t, 1, ran.Load())

			c = connectCovClient(t, url, retry, opcua.SkipNamespaceUpdate(), opcua.RequestTimeout(100*time.Millisecond))
			err = ch.call(context.Background(), c)
			require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
			require.ErrorIs(t, err, ua.StatusBadTimeout)
			require.EqualValues(t, 2, ran.Load(), "once more, by the second client")
		})
	}
}

// TestOutcome_NotCarriedOut: a request that did not leave the client, or that
// the server refused as a whole, is retried and its error does not say that
// the outcome is unknown.
func TestOutcome_NotCarriedOut(t *testing.T) {
	t.Parallel()
	for _, ch := range changes() {
		t.Run(ch.name, func(t *testing.T) {
			t.Parallel()
			retry, stop := retryAlways()
			defer stop()
			var asked, ran atomic.Int32
			_, url := newScriptedServer(t, map[uint16]server.Handler{
				ch.typeID: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
					if asked.Add(1) < 3 {
						return nil, ua.StatusBadTCPServerTooBusy
					}
					ran.Add(1)
					return ch.answer(r), nil
				},
			})
			c := connectCovClient(t, url, retry)
			require.NoError(t, ch.call(context.Background(), c))
			require.EqualValues(t, 1, ran.Load())
			require.EqualValues(t, 3, asked.Load(), "refused twice")

			// Without a policy the error is the bare status.
			asked.Store(0)
			c = connectCovClient(t, url)
			require.Equal(t, ua.StatusBadTCPServerTooBusy, ch.call(context.Background(), c))

			// A context that has ended already.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := ch.call(ctx, c)
			require.ErrorIs(t, err, context.Canceled)
			require.NotErrorIs(t, err, errors.ErrOutcomeUnknown)

			// Not connected.
			require.NoError(t, c.Close(context.Background()))
			err = ch.call(context.Background(), c)
			require.Error(t, err)
			require.NotErrorIs(t, err, errors.ErrOutcomeUnknown)
			require.EqualValues(t, 1, ran.Load())
		})
	}
}

// TestOutcome_FaultAfterwards: a server that answers with a fault that does
// not say the request was refused may have carried it out.
func TestOutcome_FaultAfterwards(t *testing.T) {
	retry, stop := retryAlways()
	defer stop()
	t.Parallel()
	var ran atomic.Int32
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.CallRequestEncodingDefaultBinary: func(context.Context, *uasc.SecureChannel, ua.Request, uint32) (ua.Response, error) {
			ran.Add(1)
			return nil, ua.StatusBadResponseTooLarge
		},
	})
	node := ua.NewStringNodeID(1, "n")
	c := connectCovClient(t, url, retry, opcua.ReturnDiagnostics(ua.ReturnDiagnosticsAll))
	_, err := c.CallMethod(context.Background(), node, node)
	require.ErrorIs(t, err, ua.StatusBadResponseTooLarge)
	require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
	require.EqualValues(t, 1, ran.Load())
}

// TestOutcome_EarlierAttempt: with RetryUnknownOutcome the error of the last
// attempt, which was not sent, does not hide that an earlier one may have been
// carried out; nor does the end of the context between two attempts.
func TestOutcome_EarlierAttempt(t *testing.T) {
	t.Parallel()
	node := ua.NewStringNodeID(1, "n")
	for _, between := range []bool{false, true} {
		t.Run(strconv.FormatBool(between), func(t *testing.T) {
			t.Parallel()
			proxy := testutil.NewChaosProxy(t, "", 1)
			proxy.SetBackend(newProxiedServer(t, proxy, map[uint16]server.Handler{
				id.CallRequestEncodingDefaultBinary: respond(func(r ua.Request) ua.Response {
					proxy.DropAll()
					return &ua.CallResponse{ResponseHeader: okHeader(r), Results: []*ua.CallMethodResult{{}}}
				}),
			}))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// The client does not reconnect: the second attempt is not sent.
			c := connectCovClient(t, proxy.EndpointURL(), opcua.RetryUnknownOutcome(true), opcua.WithRetryPolicy(retryFunc(func(attempt int, _ error) (bool, time.Duration) {
				if between && ctx.Err() == nil {
					cancel()
					return true, time.Hour
				}
				return attempt < 1, 0
			})))
			_, err := c.CallMethod(ctx, node, node)
			require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
			if between {
				require.ErrorIs(t, err, context.Canceled)
			}
		})
	}
}

// TestOutcome_AnsweredIsNotRepeated: the function that gets the response of
// Client.Send fails. The server has carried out the request and said so: it is
// not sent again, and nothing is unknown.
func TestOutcome_AnsweredIsNotRepeated(t *testing.T) {
	retry, stop := retryAlways()
	defer stop()
	t.Parallel()
	var ran atomic.Int32
	write := changes()[0]
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		write.typeID: respond(func(r ua.Request) ua.Response { ran.Add(1); return write.answer(r) }),
	})
	c := connectCovClient(t, url, retry)
	err := c.Send(context.Background(), &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: ua.NewStringNodeID(1, "n")}}}, func(ua.Response) error { return io.ErrShortBuffer })
	require.Equal(t, io.ErrShortBuffer, err)
	require.EqualValues(t, 1, ran.Load())
}

// TestOutcome_WrongNumberOfResults: an answer that does not tell what became
// of the operation.
func TestOutcome_WrongNumberOfResults(t *testing.T) {
	t.Parallel()
	node := ua.NewStringNodeID(1, "n")
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.WriteRequestEncodingDefaultBinary: respond(func(r ua.Request) ua.Response { return &ua.WriteResponse{ResponseHeader: okHeader(r)} }),
		id.CallRequestEncodingDefaultBinary:  respond(func(r ua.Request) ua.Response { return &ua.CallResponse{ResponseHeader: okHeader(r)} }),
		id.HistoryUpdateRequestEncodingDefaultBinary: respond(func(r ua.Request) ua.Response {
			return &ua.HistoryUpdateResponse{ResponseHeader: okHeader(r)}
		}),
		id.CreateMonitoredItemsRequestEncodingDefaultBinary: respond(func(r ua.Request) ua.Response {
			return &ua.CreateMonitoredItemsResponse{ResponseHeader: okHeader(r)}
		}),
		id.DeleteSubscriptionsRequestEncodingDefaultBinary: respond(func(r ua.Request) ua.Response {
			return &ua.DeleteSubscriptionsResponse{ResponseHeader: okHeader(r)}
		}),
	})
	c := connectCovClient(t, url)
	ctx := context.Background()
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Hour}, make(chan *opcua.PublishNotificationData, 8))
	require.NoError(t, err)
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(node, ua.AttributeIDValue, 1))
	require.ErrorIs(t, err, ua.StatusBadUnknownResponse)
	require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
	err = sub.Cancel(ctx)
	require.ErrorIs(t, err, ua.StatusBadUnknownResponse)
	require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
	value := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}
	for name, call := range map[string]func() error{
		"WriteValue": func() error { _, err := c.WriteValue(ctx, node, value); return err },
		"WriteValues": func() error {
			_, err := c.WriteValues(ctx, &ua.WriteValue{NodeID: node, AttributeID: ua.AttributeIDValue, Value: value})
			return err
		},
		"WriteAttribute": func() error { _, err := c.WriteAttribute(ctx, node, ua.AttributeIDValue, value); return err },
		"Call":           func() error { _, err := c.CallMethod(ctx, node, node); return err },
		"UpdateAnnotations": func() error {
			_, err := c.UpdateAnnotations(ctx, node, ua.PerformUpdateTypeRemove, opcua.HistoryAnnotation{Time: time.Now()})
			return err
		},
	} {
		err := call()
		require.ErrorIs(t, err, ua.StatusBadUnknownResponse, name)
		require.ErrorIs(t, err, errors.ErrOutcomeUnknown, name)
	}
}

// TestOutcome_Split: a request sent in parts (MaxNodesPerWrite and the like).
// Once a part was carried out, a failure of a later one leaves the outcome of
// the whole unknown, also one that the server refused.
func TestOutcome_Split(t *testing.T) {
	t.Parallel()
	l, url := newLimitServer(t)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx := context.Background()
	refs := repeat(19, func(i int) *ua.AddReferencesItem {
		return &ua.AddReferencesItem{SourceNodeID: nodeIDs(19)[i], ReferenceTypeID: ua.NewTwoByteNodeID(35), TargetNodeID: ua.NewTwoByteExpandedNodeID(1)}
	})
	l.fail("AddReferences", 2, true)
	_, err := c.AddReferences(ctx, &ua.AddReferencesRequest{ReferencesToAdd: refs})
	require.ErrorIs(t, err, ua.StatusBadUnknownResponse)
	require.ErrorIs(t, err, errors.ErrOutcomeUnknown)

	l.mu.Lock()
	l.refusal = ua.StatusBadUserAccessDenied
	l.mu.Unlock()
	for at, unknown := range map[int]bool{1: false, 2: true} {
		for service, call := range map[string]func() error{
			"AddReferences": func() error {
				_, err := c.AddReferences(ctx, &ua.AddReferencesRequest{ReferencesToAdd: refs})
				return err
			},
			"UnregisterNodes": func() error {
				_, err := c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: nodeIDs(15)})
				return err
			},
		} {
			l.fail(service, at, false)
			err := call()
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "%s, part %d", service, at)
			require.Equal(t, unknown, errors.Is(err, errors.ErrOutcomeUnknown), "%s, part %d", service, at)
		}
	}
}

// TestOutcome_Transports: the Method of a server on every transport, whose
// connections are cut while it runs. The error tells that the outcome is
// unknown; that of a request for which no connection can be made does not.
func TestOutcome_Transports(t *testing.T) {
	t.Parallel()
	var ran atomic.Int32
	var cut atomic.Pointer[relay]
	srv, urls := testutil.NewTransportTestServer(t, server.EnableUAJSON())
	f := testutil.AddFixture(t, srv)
	srv.RegisterMethod(f.MethodObject, f.SquareMethod, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		ran.Add(1)
		cut.Load().down()
		return []*ua.Variant{ua.MustVariant(int32(1))}, ua.StatusOK
	})

	for _, tt := range []struct {
		name, url string
		opts      []opcua.Option
	}{
		{"tcp", urls.TCP, nil},
		{"wss", urls.WSS, nil},
		{"https", urls.HTTPS, nil},
		{"wss json", urls.WSS, []opcua.Option{opcua.TransportProfile(ua.TransportProfileWSSJSON)}},
		{"https json", urls.HTTPS, []opcua.Option{opcua.TransportProfile(ua.TransportProfileHTTPSJSON)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			retry, stop := retryAlways()
			defer stop()
			u, err := url.Parse(tt.url)
			require.NoError(t, err)
			r := &relay{target: "localhost:" + u.Port()}
			addr := ""
			testport.BindTCP(t, func(port int) error {
				addr = fmt.Sprintf("localhost:%d", port)
				return r.up(addr)
			})
			cut.Store(r)
			u.Host = addr
			ran.Store(0)
			c := testutil.NewTransportTestClient(t, u.String(), append(tt.opts, retry, opcua.AutoReconnect(false))...)
			_, err = c.CallMethod(context.Background(), f.MethodObject, f.SquareMethod, int32(1))
			require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
			require.ErrorIs(t, err, io.EOF)
			require.EqualValues(t, 1, ran.Load())

			if u.Scheme != "https" {
				return // the request may still be written to the dead connection
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			_, err = c.CallMethod(ctx, f.MethodObject, f.SquareMethod, int32(1))
			require.Error(t, err)
			require.NotErrorIs(t, err, errors.ErrOutcomeUnknown, "no connection")
			require.EqualValues(t, 1, ran.Load())
		})
	}
}
