// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// valueMessage is a message with one data change of v.
func valueMessage(v *ua.Variant) *ua.DataChangeNotification {
	return &ua.DataChangeNotification{MonitoredItems: []*ua.MonitoredItemNotification{
		{ClientHandle: 1, Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v}},
	}}
}

// decodesBack reports whether the check takes v and, if it does, that the
// decoder takes its encoding back to the same encoding.
func decodesBack(t *testing.T, v any) bool {
	t.Helper()
	var c decodeCheck
	var ok bool
	switch v := v.(type) {
	case *ua.DataChangeNotification:
		ok = c.dataChanges(v)
	case *ua.EventNotificationList:
		ok = c.events(v)
	}
	b, err := ua.Encode(v)
	require.NoError(t, err)
	ok = ok && c.fits(len(b))
	if ok {
		got := reflect.New(reflect.TypeOf(v).Elem()).Interface()
		_, err := ua.Decode(b, got)
		require.NoError(t, err, "the check takes what the decoder refuses")
		again, err := ua.Encode(got)
		require.NoError(t, err)
		require.Equal(t, b, again)
	}
	return ok
}

type registeredValue struct {
	Name  string
	Items []int32
}

type emptyValue struct{}

type withEmpty struct{ E emptyValue }

type unexported struct{ a int32 }

type anyField struct{ A any }

type chain struct{ Next *chain }

type selfEmpty struct{ P *selfEmpty }

func init() {
	ua.RegisterExtensionObject(ua.NewStringNodeID(9, "retransmission.registeredValue"), new(registeredValue))
}

// TestDecodeCheck_Values: the check takes what the decoder takes back to the
// same encoding, and refuses the rest.
func TestDecodeCheck_Values(t *testing.T) {
	long := make([]int32, ua.MaxVariantArrayLength+1)
	nulls := make([]*ua.Variant, ua.MaxVariantArrayLength)
	for i := range nulls {
		nulls[i] = &ua.Variant{}
	}
	xml := ua.XMLElement("<a/>")
	unregistered := ua.NewExtensionObject(&struct{ A int32 }{1})
	registered := ua.NewExtensionObject(&registeredValue{Name: "a", Items: []int32{1, 2}})
	otherID := ua.NewExtensionObject(&registeredValue{Name: "a"})
	otherID.TypeID = ua.NewFourByteExpandedNodeID(0, 884)
	dims := make([]any, maxVariantDimensions+1)
	var deep any = int32(1)
	for range dims {
		deep = []any{deep}
	}

	for name, tc := range map[string]struct {
		v  any
		ok bool
	}{
		"scalars":              {richMessage(1).NotificationData[0].Value, true},
		"events":               {richMessage(1).NotificationData[1].Value, true},
		"long array":           {valueMessage(ua.MustVariant(long)), false},
		"longest array":        {valueMessage(ua.MustVariant(long[:ua.MaxVariantArrayLength])), true},
		"empty rows":           {valueMessage(ua.MustVariant([][]int32{{}, {}})), false},
		"matrix of text":       {valueMessage(ua.MustVariant([][]*ua.LocalizedText{{{Text: "a", EncodingMask: ua.LocalizedTextText}}})), true},
		"byte strings":         {valueMessage(ua.MustVariant([][]byte{{1}, nil})), true},
		"empty byte string":    {valueMessage(ua.MustVariant([]byte{})), false},
		"empty in an array":    {valueMessage(ua.MustVariant([][]byte{{1}, {}})), false},
		"variants":             {valueMessage(ua.MustVariant([]*ua.Variant{ua.MustVariant(int32(1)), {}})), true},
		"nil in variants":      {valueMessage(ua.MustVariant([]*ua.Variant{nil})), false},
		"variant of a variant": {valueMessage(ua.MustVariant(ua.MustVariant(int32(1)))), false},
		"null variants":        {valueMessage(ua.MustVariant(nulls)), true},
		"too much memory": {&ua.DataChangeNotification{MonitoredItems: []*ua.MonitoredItemNotification{
			{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(nulls)}},
			{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(nulls)}},
			{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(nulls)}},
			{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(nulls)}},
			{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(nulls)}},
		}}, false},
		"data values":            {valueMessage(ua.MustVariant([]*ua.DataValue{{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBad}})), true},
		"nil data value":         {&ua.DataChangeNotification{MonitoredItems: []*ua.MonitoredItemNotification{{}}}, false},
		"nil notification":       {&ua.DataChangeNotification{MonitoredItems: []*ua.MonitoredItemNotification{nil}}, false},
		"value without variant":  {valueMessage(nil), false},
		"diagnostic":             {valueMessage(ua.MustVariant(&ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoInnerDiagnosticInfo, InnerDiagnosticInfo: &ua.DiagnosticInfo{}})), true},
		"diagnostics":            {&ua.DataChangeNotification{DiagnosticInfos: []*ua.DiagnosticInfo{{}}}, true},
		"nil diagnostic":         {&ua.DataChangeNotification{DiagnosticInfos: []*ua.DiagnosticInfo{nil}}, false},
		"inner diagnostic gone":  {&ua.DataChangeNotification{DiagnosticInfos: []*ua.DiagnosticInfo{{EncodingMask: ua.DiagnosticInfoInnerDiagnosticInfo}}}, false},
		"registered structure":   {valueMessage(ua.MustVariant(registered)), true},
		"unregistered structure": {valueMessage(ua.MustVariant(unregistered)), false},
		"other type id":          {valueMessage(ua.MustVariant(otherID)), false},
		"xml":                    {valueMessage(ua.MustVariant(ua.NewExtensionObject(&xml))), true},
		"empty object":           {valueMessage(ua.MustVariant(&ua.ExtensionObject{})), true},
		"raw body":               {valueMessage(ua.MustVariant(&ua.ExtensionObject{TypeID: registered.TypeID, EncodingMask: ua.ExtensionObjectBinary, RawBody: []byte{1}})), false},
		"bytes body":             {valueMessage(ua.MustVariant(&ua.ExtensionObject{TypeID: registered.TypeID, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{1}})), false},
		"nil event":              {&ua.EventNotificationList{Events: []*ua.EventFieldList{nil}}, false},
		"nil event field":        {&ua.EventNotificationList{Events: []*ua.EventFieldList{{EventFields: []*ua.Variant{nil}}}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.ok, decodesBack(t, tc.v))
		})
	}

	t.Run("the decoder refuses too much memory", func(t *testing.T) {
		d := &ua.DataChangeNotification{}
		for range 5 {
			d.MonitoredItems = append(d.MonitoredItems, &ua.MonitoredItemNotification{
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(nulls)}})
		}
		b, err := ua.Encode(d)
		require.NoError(t, err)
		_, err = ua.Decode(b, new(ua.DataChangeNotification))
		if strconv.IntSize > 32 { // else the values are smaller, and just within the budget
			require.ErrorIs(t, err, ua.StatusBadEncodingLimitsExceeded)
		}
		require.False(t, decodesBack(t, d), "the walk counts at least what the decoder does")
	})

	t.Run("dimensions", func(t *testing.T) {
		v := ua.MustVariant([][]int32{{1}})
		require.True(t, decodesBack(t, valueMessage(v)))
		_, err := ua.NewVariant(deep)
		var c decodeCheck
		require.False(t, err == nil && c.variant(ua.MustVariant(deep)), "more dimensions than the decoder takes")
	})
}

// TestDecodeCheck_Walk: the walk of a value refuses what it cannot see or the
// decoder does not take back.
func TestDecodeCheck_Walk(t *testing.T) {
	var c decodeCheck
	walk := func(v any) bool { return c.value(reflect.ValueOf(v), 0) }
	require.True(t, walk(nil))
	require.False(t, walk(unexported{a: 1}))
	require.False(t, walk(anyField{A: 1}))
	require.False(t, walk((*ua.NodeID)(nil)))
	require.True(t, walk(ua.NewNumericNodeID(0, 1)))
	require.False(t, walk((*registeredValue)(nil)))
	require.True(t, walk(&registeredValue{Items: []int32{1}}))
	require.True(t, walk([2]*ua.LocalizedText{{}, {}}))
	require.False(t, walk([]*ua.LocalizedText{nil}))
	require.False(t, walk(make([]emptyValue, ua.MaxVariantArrayLength+1)))
	require.False(t, walk(make([]withEmpty, ua.MaxVariantArrayLength+1)))
	require.True(t, walk(make([]emptyValue, 2)))
	require.False(t, walk(map[int]int{}))
	require.False(t, walk((*ua.ExtensionObject)(nil)))
	dyn := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, Value: &ua.DynamicStructure{}}
	require.False(t, walk(dyn))
	noID := ua.NewExtensionObject(&registeredValue{})
	noID.TypeID = nil
	require.False(t, walk(noID))

	root := &chain{}
	for range maxWalkDepth {
		root = &chain{Next: root}
	}
	require.False(t, walk(root), "deeper than the walk goes")
	require.False(t, emptyEncoding(reflect.TypeFor[selfEmpty](), 0))
	require.False(t, emptyEncoding(reflect.TypeFor[int](), 0))
	require.True(t, emptyEncoding(reflect.TypeFor[*withEmpty](), 0))
	require.Positive(t, upperSize(reflect.TypeFor[*chain]()))
	require.Equal(t, upperSize(reflect.TypeFor[*chain]()), upperSize(reflect.TypeFor[*chain]()))
	require.Equal(t, strconv.IntSize/8, upperSize(reflect.TypeFor[*ua.Variant]()), "counted where the walk meets it")
}

// TestRetransmissionQueue_CompactRawBody: a body that does not decode, which
// compactObject does not keep, is sent again as the binary body it is, with
// the UA Binary encoding it was sent with.
func TestRetransmissionQueue_CompactRawBody(t *testing.T) {
	msg := &ua.NotificationMessage{SequenceNumber: 4, NotificationData: []*ua.ExtensionObject{
		ua.NewExtensionObject(valueMessage(ua.MustVariant(make([]int32, ua.MaxVariantArrayLength+1)))),
	}}
	require.Same(t, msg.NotificationData[0], compacted(msg).message().NotificationData[0], "kept as it was sent")

	body, err := ua.Encode(msg.NotificationData[0].Value)
	require.NoError(t, err)
	m := sentMessage{seq: 4, data: []sentData{{typeID: msg.NotificationData[0].TypeID, body: body}}}
	got := m.message()
	eo := got.NotificationData[0]
	require.Nil(t, eo.Value)
	require.Equal(t, body, eo.RawBody)
	want, err := ua.Encode(msg)
	require.NoError(t, err)
	b, err := ua.Encode(got)
	require.NoError(t, err)
	require.Equal(t, want, b)
}
