// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestStatusChanges_Limit: a session keeps maxPendingStatusChanges
// StatusChangeNotifications for its Publish requests, the first ones.
func TestStatusChanges_Limit(t *testing.T) {
	s := &session{}
	for i := range uint32(maxPendingStatusChanges) {
		s.addStatusChange(pendingStatusChange{subID: i + 1, seq: 1, status: ua.StatusBadTimeout})
	}
	require.Len(t, s.statusChanges, maxPendingStatusChanges)
	s.addStatusChange(pendingStatusChange{subID: maxPendingStatusChanges + 1, seq: 1, status: ua.StatusBadTimeout})
	require.Len(t, s.statusChanges, maxPendingStatusChanges)
	require.EqualValues(t, maxPendingStatusChanges, s.statusChanges[maxPendingStatusChanges-1].subID)
}

// TestBoundedValue_Busy: maxValueCalls value functions run at a time; one more
// is Bad_Timeout at once, and has a place again when one has returned.
func TestBoundedValue_Busy(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	done := make(chan struct{})
	held := NewNode(ua.NewStringNodeID(1, "held"), nil, nil, func() *ua.DataValue {
		entered <- struct{}{}
		<-release
		return DataValueFromValue(int32(1))
	})
	quick := NewNode(ua.NewStringNodeID(1, "quick"), nil, nil, func() *ua.DataValue { return DataValueFromValue(int32(2)) })
	hold := func() {
		go func() { held.Value(); done <- struct{}{} }()
		<-entered
	}
	for range maxValueCalls - 1 {
		hold()
	}
	require.Equal(t, int32(2), quick.Value().Value.Value(), "the last place")
	// The place is given back after the value is.
	require.Eventually(t, func() bool { return quick.Value().Status == ua.StatusOK }, 10*time.Second, time.Millisecond)
	hold()
	require.Equal(t, ua.StatusBadTimeout, quick.Value().Status)
	close(release)
	for range maxValueCalls {
		<-done
	}
	require.Eventually(t, func() bool { return quick.Value().Status == ua.StatusOK }, 10*time.Second, time.Millisecond)
}

// TestPubSubConfigurationFile_Limit: a client writes at most maxConfigFileSize
// bytes to the PubSubConfiguration file.
func TestPubSubConfigurationFile_Limit(t *testing.T) {
	t.Parallel()
	s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(pubsub.NewConfiguration(nil)),
		WithPubSubAuthorizer(func(context.Context, *MethodCaller, string) ua.StatusCode { return ua.StatusOK }))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	require.NoError(t, s.BuildPubSubModel())

	obj := ua.NewNumericNodeID(0, id.PublishSubscribePubSubConfiguration)
	sess := s.sb.NewSession()
	sec := channelsec.Message(ua.MessageSecurityModeSignAndEncrypt)
	ctx := channelsec.NewContext(context.WithValue(context.Background(), methodCallerKey{},
		&MethodCaller{SessionID: sess.ID, SecurityMode: sec.Mode}), sec)
	call := func(method uint32, args ...any) ([]*ua.Variant, ua.StatusCode) {
		var in []*ua.Variant
		for _, a := range args {
			in = append(in, ua.MustVariant(a))
		}
		mid := ua.NewNumericNodeID(0, method)
		return s.methods[methodKey(obj, mid)](ctx, obj, mid, in)
	}
	out, st := call(id.PublishSubscribePubSubConfigurationOpen, byte(fileModeWrite|fileModeEraseExisting))
	require.Equal(t, ua.StatusOK, st)
	h := out[0].Value().(uint32)
	part := make([]byte, maxConfigRead)
	for range maxConfigFileSize / len(part) {
		_, st = call(id.PublishSubscribePubSubConfigurationWrite, h, part)
		require.Equal(t, ua.StatusOK, st)
	}
	_, st = call(id.PublishSubscribePubSubConfigurationWrite, h, []byte{0})
	require.Equal(t, ua.StatusBadResourceUnavailable, st)
	_, st = call(id.PublishSubscribePubSubConfigurationClose, h)
	require.Equal(t, ua.StatusOK, st)
}

// TestHTTPSHeaders_Limit: a request whose headers are longer than
// httpsMaxHeaderBytes, and the 4 KiB that net/http adds, is refused with the
// HTTP status 431; one within the limit is read.
func TestHTTPSHeaders_Limit(t *testing.T) {
	t.Parallel()
	_, url, c := startHTTPSServer(t)
	status := func(n int) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, strings.Replace(url, "opc.https", "https", 1), http.NoBody)
		require.NoError(t, err)
		req.Header.Set("X-Fill", strings.Repeat("a", n))
		res, err := c.Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	require.Equal(t, http.StatusMethodNotAllowed, status(httpsMaxHeaderBytes-1024))
	require.Equal(t, http.StatusRequestHeaderFieldsTooLarge, status(httpsMaxHeaderBytes+8192))
}
