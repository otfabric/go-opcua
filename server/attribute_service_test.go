// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttributeService_Read(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	svc := &AttributeService{srv: srv}

	t.Run("read existing variable", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{
					NodeID:      ua.NewStringNodeID(ns.ID(), "rw_int32"),
					AttributeID: ua.AttributeIDValue,
				},
			},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)

		readResp, ok := resp.(*ua.ReadResponse)
		require.True(t, ok)
		require.Len(t, readResp.Results, 1)
		assert.Equal(t, int32(42), readResp.Results[0].Value.Value())
	})

	t.Run("read multiple nodes", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue},
				{NodeID: ua.NewStringNodeID(ns.ID(), "rw_float64"), AttributeID: ua.AttributeIDValue},
			},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)

		readResp := resp.(*ua.ReadResponse)
		require.Len(t, readResp.Results, 2)
		assert.Equal(t, int32(42), readResp.Results[0].Value.Value())
		assert.Equal(t, float64(3.14), readResp.Results[1].Value.Value())
	})

	t.Run("read node in unknown namespace", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(99, "nonexistent"), AttributeID: ua.AttributeIDValue},
			},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)

		readResp := resp.(*ua.ReadResponse)
		require.Len(t, readResp.Results, 1)
		assert.Equal(t, ua.StatusBadNodeIDUnknown, readResp.Results[0].Status)
	})

	t.Run("read unknown node", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(ns.ID(), "does_not_exist"), AttributeID: ua.AttributeIDValue},
			},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)

		readResp := resp.(*ua.ReadResponse)
		require.Len(t, readResp.Results, 1)
		assert.Equal(t, ua.StatusBadNodeIDUnknown, readResp.Results[0].Status)
	})

	t.Run("read no-access node", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(ns.ID(), "no_access"), AttributeID: ua.AttributeIDValue},
			},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)

		readResp := resp.(*ua.ReadResponse)
		require.Len(t, readResp.Results, 1)
		assert.Equal(t, ua.StatusBadNotReadable, readResp.Results[0].Status)
	})

	t.Run("read browse name attribute", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDBrowseName},
			},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)

		readResp := resp.(*ua.ReadResponse)
		require.Len(t, readResp.Results, 1)
		qn, ok := readResp.Results[0].Value.Value().(*ua.QualifiedName)
		require.True(t, ok)
		assert.Equal(t, "rw_int32", qn.Name)
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.Read(context.Background(), nil, &ua.WriteRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

func TestAttributeService_Write(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	svc := &AttributeService{srv: srv}

	t.Run("write to writable node", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{
				{
					NodeID:      ua.NewStringNodeID(ns.ID(), "rw_int32"),
					AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{
						EncodingMask: ua.DataValueValue,
						Value:        ua.MustVariant(int32(100)),
					},
				},
			},
		}
		resp, err := svc.Write(context.Background(), nil, req, 1)
		require.NoError(t, err)

		writeResp := resp.(*ua.WriteResponse)
		require.Len(t, writeResp.Results, 1)
		assert.Equal(t, ua.StatusOK, writeResp.Results[0])

		// Verify the write took effect
		readReq := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{
				{NodeID: ua.NewStringNodeID(ns.ID(), "rw_int32"), AttributeID: ua.AttributeIDValue},
			},
		}
		readResp, err := svc.Read(context.Background(), nil, readReq, 2)
		require.NoError(t, err)
		rr := readResp.(*ua.ReadResponse)
		assert.Equal(t, int32(100), rr.Results[0].Value.Value())
	})

	t.Run("write to read-only node", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{
				{
					NodeID:      ua.NewStringNodeID(ns.ID(), "ro_bool"),
					AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{
						EncodingMask: ua.DataValueValue,
						Value:        ua.MustVariant(false),
					},
				},
			},
		}
		resp, err := svc.Write(context.Background(), nil, req, 1)
		require.NoError(t, err)

		writeResp := resp.(*ua.WriteResponse)
		require.Len(t, writeResp.Results, 1)
		assert.Equal(t, ua.StatusBadUserAccessDenied, writeResp.Results[0])
	})

	t.Run("write to unknown namespace", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{
				{
					NodeID:      ua.NewStringNodeID(99, "x"),
					AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{
						EncodingMask: ua.DataValueValue,
						Value:        ua.MustVariant(int32(1)),
					},
				},
			},
		}
		resp, err := svc.Write(context.Background(), nil, req, 1)
		require.NoError(t, err)

		writeResp := resp.(*ua.WriteResponse)
		require.Len(t, writeResp.Results, 1)
		assert.Equal(t, ua.StatusBadNodeIDUnknown, writeResp.Results[0])
	})

	t.Run("write to no-access node", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{
				{
					NodeID:      ua.NewStringNodeID(ns.ID(), "no_access"),
					AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{
						EncodingMask: ua.DataValueValue,
						Value:        ua.MustVariant(int32(0)),
					},
				},
			},
		}
		resp, err := svc.Write(context.Background(), nil, req, 1)
		require.NoError(t, err)

		writeResp := resp.(*ua.WriteResponse)
		require.Len(t, writeResp.Results, 1)
		assert.Equal(t, ua.StatusBadNotWritable, writeResp.Results[0])
	})
}

func TestAttributeService_HistoryRead(t *testing.T) {
	srv := newTestServer()
	svc := &AttributeService{srv: srv}

	t.Run("returns unsupported for each node", func(t *testing.T) {
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.HistoryReadValueID{
				{NodeID: ua.NewStringNodeID(2, "rw_int32")},
				{NodeID: ua.NewStringNodeID(2, "rw_float64")},
			},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 1)
		require.NoError(t, err)

		histResp := resp.(*ua.HistoryReadResponse)
		assert.Equal(t, ua.StatusOK, histResp.ResponseHeader.ServiceResult)
		require.Len(t, histResp.Results, 2)
		assert.Equal(t, ua.StatusBadHistoryOperationUnsupported, histResp.Results[0].StatusCode)
		assert.Equal(t, ua.StatusBadHistoryOperationUnsupported, histResp.Results[1].StatusCode)
	})

	t.Run("empty request", func(t *testing.T) {
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead:   []*ua.HistoryReadValueID{},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 2)
		require.NoError(t, err)

		histResp := resp.(*ua.HistoryReadResponse)
		assert.Equal(t, ua.StatusOK, histResp.ResponseHeader.ServiceResult)
		assert.Empty(t, histResp.Results)
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.HistoryRead(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

func TestAttributeService_HistoryUpdate(t *testing.T) {
	srv := newTestServer()
	svc := &AttributeService{srv: srv}

	t.Run("returns unsupported for each detail", func(t *testing.T) {
		req := &ua.HistoryUpdateRequest{
			RequestHeader:        reqHeader(),
			HistoryUpdateDetails: []*ua.ExtensionObject{ua.NewExtensionObject(nil)},
		}
		resp, err := svc.HistoryUpdate(context.Background(), nil, req, 1)
		require.NoError(t, err)

		histResp := resp.(*ua.HistoryUpdateResponse)
		assert.Equal(t, ua.StatusOK, histResp.ResponseHeader.ServiceResult)
		require.Len(t, histResp.Results, 1)
		assert.Equal(t, ua.StatusBadHistoryOperationUnsupported, histResp.Results[0].StatusCode)
	})

	t.Run("empty request", func(t *testing.T) {
		req := &ua.HistoryUpdateRequest{
			RequestHeader:        reqHeader(),
			HistoryUpdateDetails: []*ua.ExtensionObject{},
		}
		resp, err := svc.HistoryUpdate(context.Background(), nil, req, 2)
		require.NoError(t, err)

		histResp := resp.(*ua.HistoryUpdateResponse)
		assert.Equal(t, ua.StatusOK, histResp.ResponseHeader.ServiceResult)
		assert.Empty(t, histResp.Results)
	})

	t.Run("wrong request type", func(t *testing.T) {
		_, err := svc.HistoryUpdate(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader()}, 1)
		assert.Error(t, err)
	})
}

func TestAttributeService_HistoryWithHistorian(t *testing.T) {
	srv := newTestServer()
	svc := &AttributeService{srv: srv}
	h := NewHistorian()
	nodeID := ua.NewStringNodeID(2, "Hist.Svc")
	h.EnableNode(nodeID, 100)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		h.RecordValue(nodeID, &ua.DataValue{
			EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:           ua.MustVariant(float64(i)),
			SourceTimestamp: base.Add(time.Duration(i) * time.Second),
		})
	}
	srv.SetHistorian(h)

	t.Run("read raw", func(t *testing.T) {
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadRawModifiedDetails{
				StartTime:        base,
				EndTime:          base.Add(10 * time.Second),
				NumValuesPerNode: 10,
			}),
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: nodeID}},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 1)
		require.NoError(t, err)
		hist := resp.(*ua.HistoryReadResponse)
		require.Len(t, hist.Results, 1)
		assert.Equal(t, ua.StatusOK, hist.Results[0].StatusCode)
	})

	t.Run("read modified", func(t *testing.T) {
		_ = h.UpdateData(nodeID, ua.PerformUpdateTypeReplace, []*ua.DataValue{{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(float64(99)), SourceTimestamp: base,
		}})
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadRawModifiedDetails{
				IsReadModified: true,
				StartTime:      base,
				EndTime:        base.Add(time.Second),
			}),
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: nodeID}},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 2)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusOK, resp.(*ua.HistoryReadResponse).Results[0].StatusCode)
	})

	t.Run("read at time", func(t *testing.T) {
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadAtTimeDetails{
				ReqTimes: []time.Time{base.Add(1500 * time.Millisecond)},
			}),
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: nodeID}},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 3)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusOK, resp.(*ua.HistoryReadResponse).Results[0].StatusCode)
	})

	t.Run("read processed", func(t *testing.T) {
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadProcessedDetails{
				StartTime:          base,
				EndTime:            base.Add(4 * time.Second),
				ProcessingInterval: 2000,
				AggregateType:      []*ua.NodeID{ua.NewNumericNodeID(0, id.AggregateFunctionAverage)},
			}),
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: nodeID}},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 4)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusOK, resp.(*ua.HistoryReadResponse).Results[0].StatusCode)
	})

	t.Run("release continuation points", func(t *testing.T) {
		req := &ua.HistoryReadRequest{
			RequestHeader:             reqHeader(),
			ReleaseContinuationPoints: true,
			NodesToRead: []*ua.HistoryReadValueID{
				{NodeID: nodeID, ContinuationPoint: []byte("unused")},
			},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 5)
		require.NoError(t, err)
		// A continuation point the server never issued (Part 4 §5.11.3).
		assert.Equal(t, ua.StatusBadContinuationPointInvalid, resp.(*ua.HistoryReadResponse).Results[0].StatusCode)
	})

	t.Run("update data / delete raw / delete at time", func(t *testing.T) {
		req := &ua.HistoryUpdateRequest{
			RequestHeader: reqHeader(),
			HistoryUpdateDetails: []*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.UpdateDataDetails{
					NodeID:               nodeID,
					PerformInsertReplace: ua.PerformUpdateTypeUpdate,
					UpdateValues: []*ua.DataValue{{
						EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
						Value:           ua.MustVariant(float64(7)),
						SourceTimestamp: base.Add(10 * time.Second),
					}},
				}),
				ua.NewExtensionObject(&ua.DeleteRawModifiedDetails{
					NodeID:    nodeID,
					StartTime: base.Add(10 * time.Second),
					EndTime:   base.Add(10 * time.Second),
				}),
				ua.NewExtensionObject(&ua.DeleteAtTimeDetails{
					NodeID:   nodeID,
					ReqTimes: []time.Time{base},
				}),
			},
		}
		resp, err := svc.HistoryUpdate(context.Background(), nil, req, 6)
		require.NoError(t, err)
		hist := resp.(*ua.HistoryUpdateResponse)
		require.Len(t, hist.Results, 3)
		for i, r := range hist.Results {
			assert.Equal(t, ua.StatusOK, r.StatusCode, "result %d", i)
		}
	})

	t.Run("event details on an unknown node", func(t *testing.T) {
		// Hist.Svc has data history but is no node of the address space.
		req := &ua.HistoryReadRequest{
			RequestHeader: reqHeader(),
			HistoryReadDetails: ua.NewExtensionObject(&ua.ReadEventDetails{
				StartTime: time.Unix(1, 0), EndTime: time.Now(), Filter: ua.NewEventFilter().Select("EventId").Build(),
			}),
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: nodeID}},
		}
		resp, err := svc.HistoryRead(context.Background(), nil, req, 7)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusBadNodeIDUnknown, resp.(*ua.HistoryReadResponse).Results[0].StatusCode)
	})
}

func TestAttributeService_Read_IndexRangeAndTimestamps(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	arr := ns.AddNewVariableStringNode("rw_array", []int32{10, 20, 30, 40})
	obj.AddRef(arr, id.HasComponent, true)
	svc := &AttributeService{srv: srv}
	nid := ua.NewStringNodeID(ns.ID(), "rw_array")

	t.Run("index range slice", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader:      reqHeader(),
			TimestampsToReturn: ua.TimestampsToReturnBoth,
			NodesToRead: []*ua.ReadValueID{{
				NodeID:      nid,
				AttributeID: ua.AttributeIDValue,
				IndexRange:  "0:1",
			}},
		}
		resp, err := svc.Read(context.Background(), nil, req, 1)
		require.NoError(t, err)
		rr := resp.(*ua.ReadResponse)
		require.Len(t, rr.Results, 1)
		assert.Equal(t, ua.StatusOK, rr.Results[0].Status)
		assert.Equal(t, []int32{10, 20}, rr.Results[0].Value.Value())
	})

	t.Run("index range on non-value attribute", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{{
				NodeID:      nid,
				AttributeID: ua.AttributeIDBrowseName,
				IndexRange:  "0:1",
			}},
		}
		resp, err := svc.Read(context.Background(), nil, req, 2)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusBadIndexRangeNoData, resp.(*ua.ReadResponse).Results[0].Status)
	})

	t.Run("invalid timestamps to return", func(t *testing.T) {
		req := &ua.ReadRequest{
			RequestHeader:      reqHeader(),
			TimestampsToReturn: ua.TimestampsToReturnInvalid,
			NodesToRead: []*ua.ReadValueID{{
				NodeID:      nid,
				AttributeID: ua.AttributeIDValue,
			}},
		}
		resp, err := svc.Read(context.Background(), nil, req, 3)
		require.NoError(t, err)
		rr := resp.(*ua.ReadResponse)
		assert.Equal(t, ua.StatusBadTimestampsToReturnInvalid, rr.ResponseHeader.ServiceResult)
		assert.Empty(t, rr.Results)
	})
}

func TestAttributeService_Write_IndexRangeAndEncodingMask(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	arr := ns.AddNewVariableStringNode("rw_array2", []int32{1, 2, 3})
	obj.AddRef(arr, id.HasComponent, true)
	svc := &AttributeService{srv: srv}
	nid := ua.NewStringNodeID(ns.ID(), "rw_array2")

	t.Run("index range merge", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{{
				NodeID:      nid,
				AttributeID: ua.AttributeIDValue,
				IndexRange:  "1",
				Value: &ua.DataValue{
					EncodingMask: ua.DataValueValue,
					Value:        ua.MustVariant([]int32{99}),
				},
			}},
		}
		resp, err := svc.Write(context.Background(), nil, req, 1)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusOK, resp.(*ua.WriteResponse).Results[0])

		readResp, err := svc.Read(context.Background(), nil, &ua.ReadRequest{
			RequestHeader: reqHeader(),
			NodesToRead:   []*ua.ReadValueID{{NodeID: nid, AttributeID: ua.AttributeIDValue}},
		}, 2)
		require.NoError(t, err)
		assert.Equal(t, []int32{1, 99, 3}, readResp.(*ua.ReadResponse).Results[0].Value.Value())
	})

	t.Run("unsupported encoding mask", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{{
				NodeID:      ua.NewStringNodeID(ns.ID(), "rw_int32"),
				AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{
					EncodingMask: ua.DataValueValue | ua.DataValueStatusCode,
					Value:        ua.MustVariant(int32(1)),
					Status:       ua.StatusOK,
				},
			}},
		}
		resp, err := svc.Write(context.Background(), nil, req, 3)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusBadWriteNotSupported, resp.(*ua.WriteResponse).Results[0])
	})

	// The AccessLevel decides before the DataValue's content: a read-only
	// Variable is Bad_NotWritable (Part 4 §5.11.4) also when the client sends
	// a StatusCode or a timestamp with the value (asyncua sends a Good
	// StatusCode with every write), and Bad_UserAccessDenied when only the
	// UserAccessLevel rules the write out.
	for _, tc := range []struct {
		name         string
		access, user uint8
		want         ua.StatusCode
	}{
		{"read-only", uint8(ua.AccessLevelTypeCurrentRead), uint8(ua.AccessLevelTypeCurrentRead), ua.StatusBadNotWritable},
		{"read-only for the user", uint8(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite), uint8(ua.AccessLevelTypeCurrentRead), ua.StatusBadUserAccessDenied},
	} {
		t.Run(tc.name+" with a StatusCode and a timestamp", func(t *testing.T) {
			name := "ro_" + strings.ReplaceAll(tc.name, " ", "_")
			v := ns.AddNewVariableStringNode(name, int32(5))
			require.NoError(t, v.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(tc.access)))
			require.NoError(t, v.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(tc.user)))
			obj.AddRef(v, id.HasComponent, true)
			for _, mask := range []byte{ua.DataValueValue, ua.DataValueValue | ua.DataValueStatusCode, ua.DataValueValue | ua.DataValueSourceTimestamp} {
				req := &ua.WriteRequest{
					RequestHeader: reqHeader(),
					NodesToWrite: []*ua.WriteValue{{
						NodeID:      ua.NewStringNodeID(ns.ID(), name),
						AttributeID: ua.AttributeIDValue,
						Value:       &ua.DataValue{EncodingMask: mask, Value: ua.MustVariant(int32(1)), Status: ua.StatusOK, SourceTimestamp: time.Now()},
					}},
				}
				resp, err := svc.Write(context.Background(), nil, req, 5)
				require.NoError(t, err)
				assert.Equal(t, tc.want, resp.(*ua.WriteResponse).Results[0], "encoding mask %#x", mask)
			}
			assert.Equal(t, int32(5), v.Value().Value.Value(), "the value is not written")
		})
	}

	t.Run("index range without value", func(t *testing.T) {
		req := &ua.WriteRequest{
			RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{{
				NodeID:      nid,
				AttributeID: ua.AttributeIDValue,
				IndexRange:  "0",
				Value:       nil,
			}},
		}
		resp, err := svc.Write(context.Background(), nil, req, 4)
		require.NoError(t, err)
		assert.Equal(t, ua.StatusBadTypeMismatch, resp.(*ua.WriteResponse).Results[0])
	})
}

// "Bad_IndexRangeInvalid is only used for invalid syntax of the NumericRange"
// (Part 4 §7.27): a value that cannot be read keeps its status, an Uncertain
// one has its part, and a range that cannot be written is Bad_WriteNotSupported
// (§5.11.4.2).
func TestAttributeService_IndexRangeStatus(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	svc := &AttributeService{srv: srv}
	read := func(n *Node, attr ua.AttributeID, rng string) *ua.DataValue {
		resp, err := svc.Read(context.Background(), nil, &ua.ReadRequest{RequestHeader: reqHeader(),
			NodesToRead: []*ua.ReadValueID{{NodeID: n.ID(), AttributeID: attr, IndexRange: rng}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.ReadResponse).Results[0]
	}
	write := func(n *Node, attr ua.AttributeID, rng string, v any) ua.StatusCode {
		resp, err := svc.Write(context.Background(), nil, &ua.WriteRequest{RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{{NodeID: n.ID(), AttributeID: attr, IndexRange: rng,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.WriteResponse).Results[0]
	}
	valueWith := func(name string, st ua.StatusCode, v any) *Node {
		dv := &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: st}
		if v != nil {
			dv.EncodingMask |= ua.DataValueValue
			dv.Value = ua.MustVariant(v)
		}
		return ns.AddNewVariableStringNode(name, func() *ua.DataValue { return dv })
	}

	text := ns.AddNewVariableStringNode("text", "abcdef")
	require.Equal(t, "cd", read(text, ua.AttributeIDValue, "2:3").Value.Value())
	require.Equal(t, ua.StatusBadIndexRangeNoData, read(text, ua.AttributeIDValue, "6").Status)
	require.Equal(t, ua.StatusBadIndexRangeInvalid, read(text, ua.AttributeIDValue, "2: 3").Status)
	require.Equal(t, ua.StatusOK, write(text, ua.AttributeIDValue, "2:3", "XY"))
	require.Equal(t, "abXYef", read(text, ua.AttributeIDValue, "0:9").Value.Value())

	bad := valueWith("bad", ua.StatusBadNotConnected, nil)
	require.Equal(t, ua.StatusBadNotConnected, read(bad, ua.AttributeIDValue, "0").Status)
	require.Equal(t, ua.StatusBadIndexRangeInvalid, read(bad, ua.AttributeIDValue, "x").Status)
	bad = valueWith("bad value", ua.StatusBadNotConnected, []int32{1})
	require.Equal(t, &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadNotConnected}, read(bad, ua.AttributeIDValue, "0"))
	uncertain := valueWith("uncertain", ua.StatusUncertainInitialValue, []int32{1, 2})
	require.Equal(t, []int32{2}, read(uncertain, ua.AttributeIDValue, "1").Value.Value())
	require.Equal(t, ua.StatusUncertainInitialValue, read(uncertain, ua.AttributeIDValue, "1").Status)
	require.Equal(t, ua.StatusBadIndexRangeNoData, rangeOf(nil, "0").Status)

	require.Equal(t, ua.StatusBadIndexRangeInvalid, write(text, ua.AttributeIDValue, "1:1", "x"))
	require.Equal(t, ua.StatusBadTypeMismatch, write(text, ua.AttributeIDValue, "0", nil))
	require.NoError(t, text.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDisplayName))))
	require.NoError(t, text.SetAttribute(ua.AttributeIDUserWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDisplayName))))
	require.Equal(t, ua.StatusBadWriteNotSupported, write(text, ua.AttributeIDDisplayName, "0", &ua.LocalizedText{Text: "x"}))
	null := ns.AddNewVariableStringNode("null", nil)
	require.Equal(t, ua.StatusBadIndexRangeNoData, write(null, ua.AttributeIDValue, "0", int32(1)))
}

// TestAttributeService_Write_StampsTimestamps: a written value carries the
// time the server received it as its SourceTimestamp (Part 4 §7.11.3), and
// the PubSub publisher samples it with a ServerTimestamp, the time it takes
// the value (§7.11.4). The client cannot write timestamps: this server
// answers Bad_WriteNotSupported (§5.11.4.2). Without them a PubSub
// DataSetMessage left out the timestamps its DataSetFieldContentMask
// selects, and a Read with TimestampsToReturn Source returned none.
func TestAttributeService_Write_StampsTimestamps(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	arr := ns.AddNewVariableStringNode("rw_array_ts", []int32{1, 2, 3})
	obj.AddRef(arr, id.HasComponent, true)
	svc := &AttributeService{srv: srv}

	for _, tc := range []struct {
		name  string
		write *ua.WriteValue
	}{
		{"value", &ua.WriteValue{
			NodeID:      ua.NewStringNodeID(ns.ID(), "rw_int32"),
			AttributeID: ua.AttributeIDValue,
			Value:       &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(7))},
		}},
		{"index range", &ua.WriteValue{
			NodeID:      ua.NewStringNodeID(ns.ID(), "rw_array_ts"),
			AttributeID: ua.AttributeIDValue,
			IndexRange:  "0",
			Value:       &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]int32{9})},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now()
			resp, err := svc.Write(context.Background(), nil, &ua.WriteRequest{RequestHeader: reqHeader(), NodesToWrite: []*ua.WriteValue{tc.write}}, 1)
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, resp.(*ua.WriteResponse).Results[0])
			written := time.Now()
			require.Zero(t, tc.write.Value.SourceTimestamp, "the request is not changed")

			// What the PubSub publisher samples.
			dv := srv.readPublished(&ua.PublishedVariableDataType{PublishedVariable: tc.write.NodeID, AttributeID: ua.AttributeIDValue})
			sampled := time.Now()
			require.False(t, dv.SourceTimestamp.Before(before) || dv.SourceTimestamp.After(written),
				"SourceTimestamp %v not in [%v, %v]", dv.SourceTimestamp, before, written)
			require.False(t, dv.ServerTimestamp.Before(written) || dv.ServerTimestamp.After(sampled),
				"ServerTimestamp %v not in [%v, %v]", dv.ServerTimestamp, written, sampled)
			require.NotZero(t, dv.EncodingMask&ua.DataValueSourceTimestamp)
			require.NotZero(t, dv.EncodingMask&ua.DataValueServerTimestamp)

			rr, err := svc.Read(context.Background(), nil, &ua.ReadRequest{
				RequestHeader:      reqHeader(),
				TimestampsToReturn: ua.TimestampsToReturnSource,
				NodesToRead:        []*ua.ReadValueID{{NodeID: tc.write.NodeID, AttributeID: ua.AttributeIDValue}},
			}, 2)
			require.NoError(t, err)
			require.Equal(t, dv.SourceTimestamp, rr.(*ua.ReadResponse).Results[0].SourceTimestamp)
		})
	}
}
