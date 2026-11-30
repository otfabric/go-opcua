// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// auditFile is a SnapshotFile whose content a client may write.
func auditFile() FileConfig {
	return FileConfig{Writable: true, Backend: &SnapshotFile{
		Content: func(context.Context) ([]byte, error) { return []byte("content"), nil },
		MaxSize: 1 << 10,
	}}
}

// requireFileAudit checks the one AuditUpdateMethodEventType event.
func requireFileAudit(t *testing.T, evs []*HistoricalEvent, obj, method *ua.NodeID, sc ua.StatusCode, args ...any) {
	t.Helper()
	require.Len(t, evs, 1)
	ev := evs[0]
	require.True(t, fieldOf(ev, "SourceNode").(*ua.NodeID).Equal(obj))
	require.Equal(t, "Attribute/Call", fieldOf(ev, "SourceName"))
	require.True(t, fieldOf(ev, "MethodId").(*ua.NodeID).Equal(method))
	require.Equal(t, !isBad(sc), fieldOf(ev, "Status"))
	require.Equal(t, sc, fieldOf(ev, "StatusCodeId"))
	var got []any
	for _, v := range fieldOf(ev, "InputArguments").([]*ua.Variant) {
		got = append(got, v.Value())
	}
	require.Equal(t, args, got)
}

// TestFileAudit: the Methods of FileType that write the file have an audit
// event (Part 4 §6.5.9), without the Data; those that do not write it have
// none.
func TestFileAudit(t *testing.T) {
	s, _, audits := auditTestServer(t)
	ns, _ := addTestNamespace(s)
	obj := ua.NewStringNodeID(ns.ID(), "file")
	f, err := s.AddFile(ua.NewNumericNodeID(0, id.ObjectsFolder), obj, &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "File"}, auditFile())
	require.NoError(t, err)
	sess := s.sb.NewSession()
	ctx := new(Server).withMethodCaller(context.Background(), sess, nil)
	method := func(name string) *ua.NodeID { return childPropertyID(obj, name) }
	call := func(name string, args ...any) *ua.CallMethodResult {
		vs := make([]*ua.Variant, len(args))
		for i, a := range args {
			vs[i] = ua.MustVariant(a)
		}
		return (&MethodService{srv: s}).callMethod(ctx, &ua.CallMethodRequest{ObjectID: obj, MethodID: method(name), InputArguments: vs})
	}
	evs := func() []*HistoricalEvent { return audits(id.AuditUpdateMethodEventType) }

	// Reading.
	res := call("Open", byte(ua.OpenFileModeRead))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	h := res.OutputArguments[0].Value().(uint32)
	require.Equal(t, ua.StatusOK, call("Read", h, int32(4)).StatusCode)
	require.Equal(t, ua.StatusOK, call("GetPosition", h).StatusCode)
	require.Equal(t, ua.StatusOK, call("SetPosition", h, uint64(0)).StatusCode)
	require.Equal(t, ua.StatusBadInvalidArgument, call("Read", uint32(99), int32(4)).StatusCode)
	require.Empty(t, evs())
	// Open for writing is refused: the file is open.
	const write = byte(ua.OpenFileModeWrite | ua.OpenFileModeEraseExisting)
	require.Equal(t, ua.StatusBadNotWritable, call("Open", write).StatusCode)
	requireFileAudit(t, evs(), obj, method("Open"), ua.StatusBadNotWritable, write)
	require.Equal(t, ua.StatusBadInvalidState, call("Write", h, []byte("secret")).StatusCode)
	requireFileAudit(t, evs(), obj, method("Write"), ua.StatusBadInvalidState, h, nil)
	require.Equal(t, ua.StatusOK, call("Close", h).StatusCode)
	require.Empty(t, evs())

	// Writing.
	res = call("Open", write)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	h = res.OutputArguments[0].Value().(uint32)
	requireFileAudit(t, evs(), obj, method("Open"), ua.StatusOK, write)
	require.Equal(t, ua.StatusOK, call("Write", h, []byte("secret")).StatusCode)
	requireFileAudit(t, evs(), obj, method("Write"), ua.StatusOK, h, nil)
	// Refused by the Call service, with the content where the FileHandle is.
	require.Equal(t, ua.StatusBadInvalidArgument, call("Write", []byte("secret"), h).StatusCode)
	requireFileAudit(t, evs(), obj, method("Write"), ua.StatusBadInvalidArgument, nil, nil)
	require.Equal(t, ua.StatusBadArgumentsMissing, call("Close").StatusCode)
	requireFileAudit(t, evs(), obj, method("Close"), ua.StatusBadArgumentsMissing)
	require.Equal(t, ua.StatusBadTooManyArguments, call("Close", h, true).StatusCode)
	requireFileAudit(t, evs(), obj, method("Close"), ua.StatusBadTooManyArguments, h, nil)
	require.Equal(t, ua.StatusBadInvalidArgument, call("Open", h).StatusCode)
	requireFileAudit(t, evs(), obj, method("Open"), ua.StatusBadInvalidArgument, nil)
	require.Equal(t, ua.StatusBadInvalidArgument, call("Close", write).StatusCode)
	requireFileAudit(t, evs(), obj, method("Close"), ua.StatusBadInvalidArgument, nil)
	require.Equal(t, ua.StatusOK, call("Close", h).StatusCode)
	requireFileAudit(t, evs(), obj, method("Close"), ua.StatusOK, h)
	// An unknown handle.
	require.Equal(t, ua.StatusBadInvalidArgument, call("Close", h).StatusCode)
	requireFileAudit(t, evs(), obj, method("Close"), ua.StatusBadInvalidArgument, h)

	// Without arguments that are Variants, without auditing.
	require.Nil(t, fileAuditArgument("Open", []*ua.Variant{nil}))
	s.SetAuditing(false)
	res = call("Open", write)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, ua.StatusOK, f.Close(ctx, res.OutputArguments[0].Value().(uint32)))
	require.Empty(t, evs())
}

// TestFileAudit_refusedRead: a refused call to read has no event either.
func TestFileAudit_refusedRead(t *testing.T) {
	s, _, audits := auditTestServer(t)
	ns, _ := addTestNamespace(s)
	obj := ua.NewStringNodeID(ns.ID(), "file")
	_, err := s.AddFile(ua.NewNumericNodeID(0, id.ObjectsFolder), obj, &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "File"}, auditFile())
	require.NoError(t, err)
	// The Methods that ServeFile serves are audited as those of AddFile.
	_, err = s.ServeFile(obj, auditFile())
	require.NoError(t, err)
	s.cfg.accessController = denyAllController{}
	require.Equal(t, ua.StatusBadUserAccessDenied, serviceCall(t, s, obj, childPropertyID(obj, "Open"), byte(ua.OpenFileModeRead)).StatusCode)
	require.Equal(t, ua.StatusBadUserAccessDenied, serviceCall(t, s, obj, childPropertyID(obj, "Read"), uint32(1), int32(1)).StatusCode)
	require.Empty(t, audits(id.AuditUpdateMethodEventType))
	require.Equal(t, ua.StatusBadUserAccessDenied, serviceCall(t, s, obj, childPropertyID(obj, "Open"), byte(ua.OpenFileModeWrite)).StatusCode)
	requireFileAudit(t, audits(id.AuditUpdateMethodEventType), obj, childPropertyID(obj, "Open"), ua.StatusBadUserAccessDenied, byte(ua.OpenFileModeWrite))
}

// TestAuditCallFault: a Call request that is refused as a whole has one event.
func TestAuditCallFault(t *testing.T) {
	s, _, audits := auditTestServer(t)
	obj, method := ua.NewNumericNodeID(1, 1), ua.NewNumericNodeID(1, 2)
	m := &ua.CallMethodRequest{ObjectID: obj, MethodID: method, InputArguments: []*ua.Variant{ua.MustVariant("secret")}}
	req := func(ms ...*ua.CallMethodRequest) *ua.CallRequest {
		return &ua.CallRequest{RequestHeader: reqHeader(), MethodsToCall: ms}
	}
	evs := func() []*HistoricalEvent { return audits(id.AuditUpdateMethodEventType) }

	s.changeServiceDone(nil, req(m), nil, ua.StatusBadSessionIDInvalid)
	requireFileAudit(t, evs(), obj, method, ua.StatusBadSessionIDInvalid)

	s.changeServiceDone(nil, req(m, nil), nil, ua.StatusBadTooManyOperations)
	got := evs()
	require.Len(t, got, 1)
	require.Equal(t, uint32(id.Server), fieldOf(got[0], "SourceNode").(*ua.NodeID).IntID())
	require.Equal(t, "Attribute/Call", fieldOf(got[0], "SourceName"))
	require.Nil(t, fieldOf(got[0], "MethodId"))
	require.Equal(t, ua.StatusBadTooManyOperations, fieldOf(got[0], "StatusCodeId"))
	require.Contains(t, auditMessage(got[0]), "Call: ")
	s.changeServiceDone(nil, req(nil), nil, ua.StatusBadInternalError)
	require.Len(t, evs(), 1)

	// A request without Methods, one that was handled, and auditing off.
	s.changeServiceDone(nil, req(), nil, ua.StatusBadNothingToDo)
	s.changeServiceDone(nil, req(m), &ua.CallResponse{}, nil)
	s.SetAuditing(false)
	s.changeServiceDone(nil, req(m), nil, ua.StatusBadSessionIDInvalid)
	require.Empty(t, evs())
}
