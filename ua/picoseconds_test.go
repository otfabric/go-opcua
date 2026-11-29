// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/binary"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// "The Picoseconds shall be set to 0 when the DateTime value is
// DateTime.MinValue or DateTime.MaxValue" (Part 6 §5.1.4), encoded and decoded.
func TestPicosecondsOfMinAndMax(t *testing.T) {
	const all = DataValueSourceTimestamp | DataValueSourcePicoseconds | DataValueServerTimestamp | DataValueServerPicoseconds
	ts := time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC)
	maxValue := time.Unix(math.MaxInt64/10_000_000-11644473600, math.MaxInt64%10_000_000*100).UTC()
	for _, c := range []struct {
		name string
		at   time.Time
		want uint16
	}{
		{"min", time.Time{}, 0},
		{"before 1601", time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC), 0},
		{"limit", time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), 0},
		{"max", maxValue, 0},
		{"just below the limit", time.Date(9999, 12, 31, 23, 59, 58, 0, time.UTC), 7},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, dv := range []*DataValue{
				{EncodingMask: all, SourceTimestamp: c.at, SourcePicoseconds: 7, ServerTimestamp: ts, ServerPicoseconds: 9},
				{EncodingMask: all, SourceTimestamp: ts, SourcePicoseconds: 9, ServerTimestamp: c.at, ServerPicoseconds: 7},
			} {
				check := func(got *DataValue) {
					t.Helper()
					at, other := got.SourcePicoseconds, got.ServerPicoseconds
					set := got.Has(DataValueSourcePicoseconds)
					if dv.ServerPicoseconds == 7 {
						at, other = other, at
						set = got.Has(DataValueServerPicoseconds)
					}
					require.Equal(t, c.want, at)
					require.Equal(t, uint16(9), other)
					require.Equal(t, c.want != 0, set)
				}
				var got DataValue
				b, err := dv.Encode()
				require.NoError(t, err)
				_, err = got.Decode(b)
				require.NoError(t, err)
				check(&got)

				for _, form := range []JSONForm{JSONCompact, JSONVerbose, JSONLegacyReversible} {
					b, err = EncodeJSON(dv, WithJSONForm(form))
					require.NoError(t, err)
					got = DataValue{}
					require.NoError(t, DecodeJSON(b, &got))
					check(&got)
				}
				b, err = EncodeXML(dv)
				require.NoError(t, err)
				got = DataValue{}
				require.NoError(t, DecodeXML(b, &got))
				check(&got)
			}
		})
	}

	// A peer that sends them.
	var dv DataValue
	wire := []byte{all}
	wire = binary.LittleEndian.AppendUint64(wire, math.MaxInt64)
	wire = append(wire, 1, 0)
	wire = binary.LittleEndian.AppendUint64(wire, 0)
	_, err := dv.Decode(append(wire, 2, 0))
	require.NoError(t, err)
	require.Equal(t, DataValue{EncodingMask: DataValueSourceTimestamp | DataValueServerTimestamp, Value: &Variant{}, SourceTimestamp: maxValue}, dv)
	dv = DataValue{}
	require.NoError(t, DecodeJSON([]byte(`{"SourceTimestamp":"9999-12-31T23:59:59Z","SourcePicoseconds":1,"ServerPicoseconds":2}`), &dv))
	require.Equal(t, DataValue{EncodingMask: DataValueSourceTimestamp, SourceTimestamp: dateTimeLimit}, dv)
	dv = DataValue{}
	require.NoError(t, DecodeXML([]byte(`<DataValue><SourceTimestamp>9999-12-31T23:59:59Z</SourceTimestamp><SourcePicoseconds>1</SourcePicoseconds><ServerPicoseconds>2</ServerPicoseconds></DataValue>`), &dv))
	require.Equal(t, DataValue{EncodingMask: DataValueSourceTimestamp, SourceTimestamp: dateTimeLimit}, dv)
}

// A DateTime is a "64-bit signed integer"; a time before the null DateTime is
// the earliest time (Part 6 §5.2.2.5).
//
// Regression: it was DateTime.MaxValue.
func TestReadTime_Before1601(t *testing.T) {
	for _, ticks := range []int64{0, -1, math.MinInt64} {
		b := NewBuffer(binary.LittleEndian.AppendUint64(nil, uint64(ticks)))
		require.True(t, b.ReadTime().IsZero(), "%d", ticks)
		require.NoError(t, b.Error())
	}
	b := NewBuffer(binary.LittleEndian.AppendUint64(nil, math.MaxInt64))
	require.Equal(t, 30828, b.ReadTime().Year())
}
