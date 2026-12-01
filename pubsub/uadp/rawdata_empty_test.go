// SPDX-License-Identifier: MIT

package uadp

import (
	"encoding/binary"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// rawNothing is a structure whose own decoder reads nothing.
type rawNothing struct{}

func (rawNothing) Encode() ([]byte, error)     { return nil, nil }
func (*rawNothing) Decode([]byte) (int, error) { return 0, nil }

// TestRawDataWithoutContent: a field of a DataType whose values take no bytes
// is refused, whether it is a scalar or an array, and the length of the array
// allocates nothing. It does not run in parallel: it measures allocations, and
// the registered types are those of the program.
func TestRawDataWithoutContent(t *testing.T) {
	own := ua.NewNumericNodeID(3, 9_999_997)
	ua.RegisterExtensionObject(own, new(rawNothing))
	const fields, count = 30, 40_000
	for _, dt := range []*ua.NodeID{
		ns0(id.FilterOperand), ns0(id.Union), ns0(id.MonitoringFilter), ns0(id.HistoryReadDetails), ns0(id.NotificationData), own,
	} {
		for _, rank := range []int32{-1, 1, 2} {
			md := &ua.DataSetMetaDataType{}
			msg := h(t, "01 03")
			for range fields {
				f := rawStruct(dt)
				f.ValueRank = rank
				md.Fields = append(md.Fields, f)
				if rank == 2 {
					msg = binary.LittleEndian.AppendUint32(msg, 2)
					msg = binary.LittleEndian.AppendUint32(msg, 1)
				}
				if rank > 0 {
					msg = binary.LittleEndian.AppendUint32(msg, count)
				}
			}
			msg = append(msg, make([]byte, count)...)
			opts := &DecodeOptions{MetaData: metaLookup(md)}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := Decode(msg, opts)
			runtime.ReadMemStats(&after)
			require.ErrorIs(t, err, ErrUnsupported, "%v, ValueRank %d", dt, rank)
			require.ErrorContains(t, err, "without content")
			require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(2<<20), "%v, ValueRank %d", dt, rank)
		}
	}
	require.ErrorIs(t, CheckRawData(&ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{rawStruct(ns0(id.FilterOperand))}}), ErrRawData)
}
