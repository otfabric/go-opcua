// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// fill adds n server applications to the directory, with the name and the
// DiscoveryUrls of rec, without a Method call for each.
func (e *env) fill(n int, name string, urls ...string) {
	e.gds.mu.Lock()
	defer e.gds.mu.Unlock()
	for i := range n {
		rec := record(fmt.Sprintf("urn:fill:%05d", i), urls...)
		rec.ApplicationNames = []*ua.LocalizedText{ua.NewLocalizedText(name)}
		app := &Application{ID: fmt.Sprintf("00000000-0000-0000-0000-%012d", i), Record: rec}
		app.assignRecordIDs(e.gds.meta)
		e.gds.apps[app.ID] = app
		e.gds.byURI[rec.ApplicationURI] = app.ID
	}
}

// TestQuery_Work: the work of the patterns of one query is bounded. A client that
// asks for a number of records goes on with NextRecordId; one that takes the
// result for all records gets no part of them.
func TestQuery_Work(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	e.gds.queryWork = maxQueryWork / 16
	e.fill(100, strings.Repeat("n", maxStringLen))
	ctx := ctxT(t)
	c := e.anonymous()
	pattern := strings.Repeat("%n", 100) // 200 bytes: 5 records have the work of a query
	_, err := c.QueryApplications(ctx, &gds.ApplicationQuery{ApplicationName: pattern})
	require.ErrorIs(t, err, ua.StatusBadQueryTooComplex)
	_, err = c.QueryServers(ctx, &gds.ServerQuery{ApplicationName: pattern})
	require.ErrorIs(t, err, ua.StatusBadQueryTooComplex)
	_, err = c.QueryServers(ctx, &gds.ServerQuery{ApplicationName: pattern, MaxRecordsToReturn: 1})
	require.ErrorIs(t, err, ua.StatusBadQueryTooComplex)

	// Pages, whether records match or not.
	for _, uri := range []string{"", "urn:none"} {
		r, err := c.QueryApplications(ctx, &gds.ApplicationQuery{ApplicationName: pattern, ApplicationURI: uri, MaxRecordsToReturn: 50})
		require.NoError(t, err)
		require.NotZero(t, r.NextRecordID)
		next, err := c.QueryApplications(ctx, &gds.ApplicationQuery{ApplicationName: pattern, ApplicationURI: uri, MaxRecordsToReturn: 50, StartingRecordID: r.NextRecordID})
		require.NoError(t, err)
		require.Greater(t, next.NextRecordID, r.NextRecordID)
		if uri == "" {
			require.NotEmpty(t, r.Applications)
			require.NotEqual(t, r.Applications[len(r.Applications)-1].ApplicationURI, next.Applications[0].ApplicationURI)
		} else {
			require.Empty(t, r.Applications)
		}
	}
	// A pattern that fits all records.
	r, err := c.QueryApplications(ctx, &gds.ApplicationQuery{ApplicationURI: "urn:fill:%"})
	require.NoError(t, err)
	require.Len(t, r.Applications, 100)
	require.Zero(t, r.NextRecordID)
}

// TestQuery_Pages: every record is in one page.
func TestQuery_Pages(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	e.fill(25, "n", "opc.tcp://a:1", "opc.tcp://b:2")
	ctx := ctxT(t)
	c := e.anonymous()
	var uris []string
	for start := uint32(0); ; {
		r, err := c.QueryApplications(ctx, &gds.ApplicationQuery{StartingRecordID: start, MaxRecordsToReturn: 10})
		require.NoError(t, err)
		for _, a := range r.Applications {
			uris = append(uris, a.ApplicationURI)
		}
		if start = r.NextRecordID; start == 0 {
			break
		}
	}
	require.Len(t, uris, 25)
	n := 0
	for start := uint32(0); ; {
		r, err := c.QueryServers(ctx, &gds.ServerQuery{StartingRecordID: start, MaxRecordsToReturn: 7})
		require.NoError(t, err)
		if len(r.Servers) == 0 {
			break
		}
		n += len(r.Servers)
		start = r.Servers[len(r.Servers)-1].RecordID
	}
	require.Equal(t, 50, n)
}

// TestQuery_Size: the texts of one result are bounded.
func TestQuery_Size(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	urls := make([]string, maxURLs)
	for i := range urls {
		urls[i] = fmt.Sprintf("opc.tcp://%s:%d", strings.Repeat("h", 4000), i+1)
	}
	e.fill(100, "n", urls...)
	ctx := ctxT(t)
	c := e.anonymous()
	_, err := c.QueryApplications(ctx, nil)
	require.ErrorIs(t, err, ua.StatusBadQueryTooComplex)
	_, err = c.QueryServers(ctx, nil)
	require.ErrorIs(t, err, ua.StatusBadQueryTooComplex)
	r, err := c.QueryServers(ctx, &gds.ServerQuery{MaxRecordsToReturn: 10})
	require.NoError(t, err)
	require.Len(t, r.Servers, 10)
	a, err := c.QueryApplications(ctx, &gds.ApplicationQuery{MaxRecordsToReturn: 5})
	require.NoError(t, err)
	require.Len(t, a.Applications, 5)
}

// TestQuery_Concurrent: the Methods of other sessions do not wait for a query.
func TestQuery_Concurrent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	obj, m := ua.NewNumericNodeID(0, id.Server), ua.NewNumericNodeID(0, id.ServerGetMonitoredItems)
	e.srv.RegisterSerialMethod(obj, m, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusBadNothingToDo
	})
	ctx := ctxT(t)
	query, other := e.anonymous(), e.dial(dialOpts{})
	_, err := query.Namespace(ctx)
	require.NoError(t, err)
	for name, call := range map[string]func() error{
		"QueryApplications": func() error { _, err := query.QueryApplications(ctx, nil); return err },
		"QueryServers":      func() error { _, err := query.QueryServers(ctx, nil); return err },
	} {
		done := make(chan error, 1)
		e.gds.mu.Lock()
		go func() { done <- call() }()
		// The query is in its handler, where it waits for the lock of the GDS.
		ok := false
		for deadline := time.Now().Add(30 * time.Second); !ok && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			buf := make([]byte, 4<<20)
			ok = strings.Contains(string(buf[:runtime.Stack(buf, true)]), fmt.Sprintf("gdsserver.(*GDS).enter(%p", e.gds))
		}
		var res *ua.CallMethodResult
		if ok {
			res, err = other.Call(ctx, &ua.CallMethodRequest{ObjectID: obj, MethodID: m, InputArguments: []*ua.Variant{ua.MustVariant(uint32(1))}})
		}
		e.gds.mu.Unlock()
		require.True(t, ok, name)
		require.NoError(t, err, name)
		require.Equal(t, ua.StatusBadNothingToDo, res.StatusCode, name)
		require.NoError(t, <-done, name)
	}
}
