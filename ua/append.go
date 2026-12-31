// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/binary"
	"math"
	"time"

	"github.com/otfabric/go-opcua/errors"
)

// The built-in types that Go has, in the UA Binary encoding (Part 6 §5.2.2).

func appendBool(b []byte, v bool) []byte {
	if v {
		return append(b, 1)
	}
	return append(b, 0)
}

func appendUint16(b []byte, n uint16) []byte { return binary.LittleEndian.AppendUint16(b, n) }
func appendUint32(b []byte, n uint32) []byte { return binary.LittleEndian.AppendUint32(b, n) }
func appendUint64(b []byte, n uint64) []byte { return binary.LittleEndian.AppendUint64(b, n) }

func appendFloat32(b []byte, n float32) []byte {
	if n != n {
		return appendUint32(b, f32qnan)
	}
	return appendUint32(b, math.Float32bits(n))
}

func appendFloat64(b []byte, n float64) []byte {
	if n != n {
		return appendUint64(b, f64qnan)
	}
	return appendUint64(b, math.Float64bits(n))
}

// appendString appends a String, the null String for an empty one.
func appendString(b []byte, s string) ([]byte, error) {
	if s == "" {
		return appendUint32(b, null), nil
	}
	if len(s) > math.MaxInt32 {
		return b, errors.ErrArrayTooLarge
	}
	return append(appendUint32(b, uint32(len(s))), s...), nil
}

// appendByteString appends a ByteString, the null ByteString for nil.
func appendByteString(b, d []byte) ([]byte, error) {
	if len(d) > math.MaxInt32 {
		return b, errors.ErrArrayTooLarge
	}
	if d == nil {
		return appendUint32(b, null), nil
	}
	return append(appendUint32(b, uint32(len(d))), d...), nil
}

// appendTime appends a DateTime, in "100 nanosecond intervals since January 1,
// 1601". Part 6 §5.2.2.5: a value at or before 1601-01-01 encodes as 0 (the
// null DateTime), one at or after 9999-12-31 23:59:59 UTC as MaxInt64, which
// ReadTime decodes as the latest time it can represent. UnixNano would
// overflow outside of 1678..2262.
func appendTime(b []byte, v time.Time) []byte {
	var ts uint64
	if !v.IsZero() {
		switch secs := v.Unix() + 11644473600; {
		case !v.Before(dateTimeLimit):
			ts = math.MaxInt64
		case secs > 0 || (secs == 0 && v.Nanosecond() >= 100):
			ts = uint64(secs)*10_000_000 + uint64(v.Nanosecond()/100)
		}
	}
	return appendUint64(b, ts)
}
