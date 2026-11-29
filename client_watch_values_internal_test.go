// SPDX-License-Identifier: MIT

package opcua

import (
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestSameStatusValue: what WatchValues with Read takes for a change, the
// DataChangeTrigger STATUS_VALUE of Part 4 §7.10.
func TestSameStatusValue(t *testing.T) {
	t.Parallel()
	dv := func(v any) *ua.DataValue { return &ua.DataValue{Value: ua.MustVariant(v)} }
	none := &ua.DataValue{}
	nan := math.NaN()
	for name, tt := range map[string]struct {
		a, b *ua.DataValue
		same bool
	}{
		"equal":                {dv(int32(1)), dv(int32(1)), true},
		"value":                {dv(int32(1)), dv(int32(2)), false},
		"type":                 {dv(int32(1)), dv(uint32(1)), false},
		"status":               {dv(int32(1)), &ua.DataValue{Value: ua.MustVariant(int32(1)), Status: ua.StatusUncertain}, false},
		"no values":            {none, &ua.DataValue{}, true},
		"no value, a value":    {none, dv(int32(1)), false},
		"null, null":           {dv(nil), dv(nil), true},
		"strings":              {dv("a"), dv("b"), false},
		"NaN":                  {dv(nan), dv(nan), true},
		"NaN32":                {dv(float32(nan)), dv(float32(nan)), true},
		"enters NaN":           {dv(1.0), dv(nan), false},
		"floats":               {dv(1.0), dv(1.5), false},
		"zeros":                {dv([]float64{0, nan}), dv([]float64{math.Copysign(0, -1), nan}), true},
		"arrays":               {dv([]int32{1, 2}), dv([]int32{1, 3}), false},
		"array lengths":        {dv([]int32{1, 2}), dv([]int32{1}), false},
		"arrays with NaN":      {dv([]float64{1, nan}), dv([]float64{1, nan}), true},
		"null and empty array": {dv([]int32(nil)), dv([]int32{}), true},
		"null and empty bytes": {dv([]byte(nil)), dv([]byte{}), true},
		"scalar and array":     {dv(int32(1)), dv([]int32{1}), false},
		"matrices":             {dv([][]int32{{1, 2}}), dv([][]int32{{1}, {2}}), false},
	} {
		require.Equal(t, tt.same, sameStatusValue(tt.a, tt.b), name)
		require.Equal(t, tt.same, sameStatusValue(tt.b, tt.a), name)
	}
	// A null value against one, which two Variants of the same type cannot
	// have.
	require.False(t, sameElements(reflect.Value{}, reflect.ValueOf(1)))
	require.False(t, sameElements(reflect.ValueOf(1), reflect.Value{}))
}

// TestValueWatchNotified: the notifications of a Subscription as WatchValues
// reports them; those that are not about one of its nodes are left out.
func TestValueWatchNotified(t *testing.T) {
	t.Parallel()
	var values []ValueChange
	var errs []error
	goOn := true
	w := &valueWatch{
		nodeIDs: []*ua.NodeID{ua.NewNumericNodeID(1, 1), ua.NewNumericNodeID(1, 2)},
		yield: func(v ValueChange, err error) bool {
			if err != nil {
				errs = append(errs, err)
			} else {
				values = append(values, v)
			}
			return goOn
		},
	}
	dv := &ua.DataValue{Value: ua.MustVariant(int32(1))}
	data := &PublishNotificationData{Value: &ua.DataChangeNotification{MonitoredItems: []*ua.MonitoredItemNotification{
		nil,
		{ClientHandle: 0},
		{ClientHandle: 2, Value: dv},
		{ClientHandle: math.MaxUint32, Value: dv},
		{ClientHandle: 1, Value: dv},
		{ClientHandle: 0, Value: dv},
	}}}
	require.True(t, w.notified(data))
	require.Equal(t, []ValueChange{
		{Index: 1, NodeID: w.nodeIDs[1], Value: dv},
		{Index: 0, NodeID: w.nodeIDs[0], Value: dv},
	}, values)

	require.True(t, w.notified(&PublishNotificationData{Value: &ua.EventNotificationList{}}))
	failed := errors.New("failed")
	require.True(t, w.notified(&PublishNotificationData{Error: failed}))
	require.True(t, w.notified(&PublishNotificationData{Value: &ua.StatusChangeNotification{Status: ua.StatusBadTimeout}}))
	require.Len(t, errs, 2)
	require.ErrorIs(t, errs[0], failed)
	require.ErrorIs(t, errs[1], ua.StatusBadTimeout)
	require.False(t, w.stopped)

	// The consumer stops at the first value.
	goOn, values = false, nil
	require.False(t, w.notified(data))
	require.Len(t, values, 1)
	require.True(t, w.stopped)
}
