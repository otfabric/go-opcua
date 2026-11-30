package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// fieldsProvider is a Historian that stores some fields of the events of typ.
type fieldsProvider struct {
	*Historian
	typ    *ua.NodeID
	fields []string
}

func (p *fieldsProvider) EventHistoryFields(_, typ *ua.NodeID) ([]string, bool) {
	return p.fields, p.typ.Equal(typ)
}

// TestHistoryUpdateEvents_MandatoryFields: the SelectClauses of an Insert and an
// Update have all mandatory fields that are configured to be stored for the
// EventType (Part 11 §6.9.4.2, §6.9.4.4); those of a Replace need the EventId
// (§6.9.4.3).
func TestHistoryUpdateEvents_MandatoryFields(t *testing.T) {
	e := newEventTypes(t)
	s := e.s
	rule := func(n *Node, r uint32) { n.AddRef(s.Node(ua.NewNumericNodeID(0, r)), id.HasModellingRule, true) }
	at := func(name string) *Node { return s.Node(ua.NewStringNodeID(e.ns.ID(), name)) }
	// MachineEventType: Count, Part and its Serial are Mandatory, Text Optional;
	// the Part is its own component, which ends. SubEventType makes Text Mandatory
	// and has the Mandatory field Own.
	for _, n := range []string{"Count", "Part", "Serial"} {
		rule(at(n), id.ModellingRuleMandatory)
	}
	rule(at("Text"), id.ModellingRuleOptional)
	at("Part").AddRef(at("Part"), id.HasComponent, true)
	text := e.ns.AddNode(NewNode(ua.NewStringNodeID(e.ns.ID(), "SubText"), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName: DataValueFromValue(e.name("Text")),
		ua.AttributeIDDataType:   DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.String)),
		ua.AttributeIDValueRank:  DataValueFromValue(valueRankScalar),
	}, nil, nil))
	e.sub.AddRef(text, id.HasProperty, true)
	rule(text, id.ModellingRuleMandatory)
	e.field(e.sub, "Own", id.Int32, valueRankScalar)
	rule(at("Own"), id.ModellingRuleMandatory)

	src := e.node("Source", ua.NodeClassObject, map[ua.AttributeID]*ua.DataValue{ua.AttributeIDEventNotifier: DataValueFromValue(byte(0))})
	h := NewHistorian()
	h.EnableEvents(src.ID(), 0)
	s.SetHistorian(h)
	svc := &AttributeService{srv: s}
	enable := func(f *ua.EventFilter) {
		require.NoError(t, s.EnableEventHistory(src.ID(), EventHistoryOptions{Writable: true, Filter: f}))
	}
	enable(nil)

	clause := func(path ...string) *ua.SimpleAttributeOperand {
		c := &ua.SimpleAttributeOperand{TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), AttributeID: ua.AttributeIDValue}
		for _, p := range path {
			q := &ua.QualifiedName{Name: p}
			if at(p) != nil {
				q = e.name(p)
				c.TypeDefinitionID = e.sub.ID()
			}
			c.BrowsePath = append(c.BrowsePath, q)
		}
		return c
	}
	filter := func(paths ...[]string) *ua.EventFilter {
		f := &ua.EventFilter{}
		for _, p := range paths {
			f.SelectClauses = append(f.SelectClauses, clause(p...))
		}
		return f
	}
	p := func(path ...string) []string { return path }
	values := map[string]any{"EventType": nil, "Time": evAt(1), "Count": int32(3), "Serial": "s", "Text": "t", "Own": int32(4), "Severity": uint16(5), "ReceiveTime": evAt(2)}
	n := 0
	row := func(typ *ua.NodeID, eventID []byte, f *ua.EventFilter) *ua.HistoryEventFieldList {
		out := &ua.HistoryEventFieldList{}
		for _, c := range f.SelectClauses {
			name := c.BrowsePath[len(c.BrowsePath)-1].Name
			v := values[name]
			switch name {
			case "EventType":
				v = typ
			case "EventId":
				v = eventID
			}
			out.EventFields = append(out.EventFields, ua.MustVariant(v))
		}
		return out
	}
	update := func(perform ua.PerformUpdateType, typ *ua.NodeID, f *ua.EventFilter) *ua.HistoryUpdateResult {
		n++
		return historyUpdate(t, svc, &ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: perform, Filter: f,
			EventData: []*ua.HistoryEventFieldList{row(typ, []byte(fmt.Sprint("n", n)), f)}})[0]
	}

	base := ua.NewNumericNodeID(0, id.BaseEventType)
	min := [][]string{p("EventType"), p("Time")}
	mandatory := append(min[:2:2], p("ReceiveTime"), p("Message"), p("Severity"))
	machine := append(mandatory[:5:5], p("Count"), p("Part", "Serial"))
	sub := append(machine[:7:7], p("Text"), p("Own"))
	without := func(fields [][]string, drop int) *ua.EventFilter {
		return filter(append(fields[:drop:drop], fields[drop+1:]...)...)
	}
	for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
		for _, tc := range []struct {
			name   string
			typ    *ua.NodeID
			fields [][]string
		}{
			{"BaseEventType", base, mandatory}, {"MachineEventType", e.machine.ID(), machine}, {"SubEventType", e.sub.ID(), sub},
		} {
			name := fmt.Sprint(perform, " ", tc.name)
			r := update(perform, tc.typ, filter(tc.fields...))
			require.Equal(t, ua.StatusOK, r.StatusCode, name)
			require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, r.OperationResults, name)
			before := len(allEvents(t, h, src))
			for i := range tc.fields {
				r := update(perform, tc.typ, without(tc.fields, i))
				require.Equal(t, ua.StatusBadArgumentsMissing, r.StatusCode, "%s without %v", name, tc.fields[i])
				require.Empty(t, r.OperationResults, name)
			}
			require.Len(t, allEvents(t, h, src), before, "nothing is written")
		}
		// One event of another type in the request: none is written.
		f := filter(mandatory...)
		r := historyUpdate(t, svc, &ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: perform, Filter: f,
			EventData: []*ua.HistoryEventFieldList{row(base, nil, f), row(base, nil, f), row(e.machine.ID(), nil, f)}})[0]
		require.Equal(t, ua.StatusBadArgumentsMissing, r.StatusCode)
		// A value of the wrong type or shape, also in a nested field.
		for field, bad := range map[string]any{"Count": "x", "Serial": int32(1), "Message": "text", "Severity": int32(1)} {
			f := filter(machine...)
			good := values[field]
			values[field] = bad
			require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, update(perform, e.machine.ID(), f).OperationResults, field)
			values[field] = []int32{1}
			require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, update(perform, e.machine.ID(), f).OperationResults, field)
			values[field] = good
		}
		// An EventType the server does not know has its own status.
		r = update(perform, src.ID(), f)
		require.Equal(t, []ua.StatusCode{ua.StatusBadTypeDefinitionInvalid}, r.OperationResults)
	}
	// A field of the name in another namespace is another field.
	f := filter(machine...)
	f.SelectClauses[5].BrowsePath = []*ua.QualifiedName{{Name: "Count"}}
	require.Equal(t, ua.StatusBadArgumentsMissing, update(ua.PerformUpdateTypeInsert, e.machine.ID(), f).StatusCode)

	t.Run("the fields of a Condition", func(t *testing.T) {
		paths := s.mandatoryEventFields(ua.NewNumericNodeID(0, id.AlarmConditionType))
		var keys []string
		for _, p := range paths {
			keys = append(keys, eventFieldPath(p))
		}
		require.Subset(t, keys, []string{"EventId", "Severity", "ConditionName", "EnabledState", "EnabledState/Id", "ActiveState/Id", "AckedState/Id", "Quality/SourceTimestamp"})
		for _, k := range []string{"LocalTime", "ConfirmedState", "ConfirmedState/Id", "EnabledState/EffectiveDisplayName", "Enable"} {
			require.NotContains(t, keys, k)
		}
		require.Empty(t, s.mandatoryEventFields(nil))
		// A type without supertype has the fields of the BaseEventType.
		require.Len(t, s.mandatoryEventFields(e.node("Alone", ua.NodeClassObjectType, nil).ID()), 8)
	})

	t.Run("the fields configured to be stored", func(t *testing.T) {
		defer enable(nil)
		enable(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{clause("Severity"), clause("Count")}})
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(ua.PerformUpdateTypeInsert, base, filter(p("EventType"), p("Time"), p("Severity"))).OperationResults)
		require.Equal(t, ua.StatusBadArgumentsMissing, update(ua.PerformUpdateTypeInsert, base, filter(min...)).StatusCode)
		require.Equal(t, ua.StatusBadArgumentsMissing, update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(p("EventType"), p("Time"), p("Severity"))).StatusCode)
		r := update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(p("EventType"), p("Time"), p("Severity"), p("Count"), p("Part", "Serial")))
		require.Equal(t, []ua.StatusCode{ua.StatusGoodDataIgnored}, r.OperationResults)
	})

	t.Run("the fields of the provider", func(t *testing.T) {
		defer s.SetHistorian(h)
		s.SetHistorian(&fieldsProvider{Historian: h, typ: e.machine.ID(), fields: []string{"Count", "Text"}})
		sel := append(min[:2:2], p("Count"))
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(sel...)).OperationResults)
		require.Equal(t, ua.StatusBadArgumentsMissing, update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(min...)).StatusCode)
		r := update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(append(sel, p("Part", "Serial"))...))
		require.Equal(t, []ua.StatusCode{ua.StatusGoodDataIgnored}, r.OperationResults)
		// Another type has what the filter selects: everything.
		require.Equal(t, ua.StatusBadArgumentsMissing, update(ua.PerformUpdateTypeInsert, base, filter(min...)).StatusCode)
		// The type of the event that a Replace names decides.
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(append(sel, p("EventId"))...)).OperationResults)
		rep := filter(p("EventId"), p("Severity"))
		r = historyUpdate(t, svc, &ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: ua.PerformUpdateTypeReplace, Filter: rep,
			EventData: []*ua.HistoryEventFieldList{row(nil, []byte(fmt.Sprint("n", n)), rep)}})[0]
		require.Equal(t, []ua.StatusCode{ua.StatusGoodDataIgnored}, r.OperationResults)
		// The filter limits what the provider names.
		defer enable(nil)
		enable(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{clause("Text")}})
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(ua.PerformUpdateTypeInsert, e.machine.ID(), filter(min...)).OperationResults)
	})

	t.Run("Replace", func(t *testing.T) {
		f := filter(append(machine, p("EventId"))...)
		ins := historyUpdate(t, svc, &ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert, Filter: f,
			EventData: []*ua.HistoryEventFieldList{row(e.machine.ID(), []byte("r"), f), row(e.machine.ID(), []byte("r"), f)}})[0]
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted, ua.StatusBadEntryExists}, ins.OperationResults)
		do := func(fields []any, paths ...[]string) *ua.HistoryUpdateResult {
			l := &ua.HistoryEventFieldList{}
			for _, v := range fields {
				l.EventFields = append(l.EventFields, ua.MustVariant(v))
			}
			return historyUpdate(t, svc, &ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: ua.PerformUpdateTypeReplace, Filter: filter(paths...),
				EventData: []*ua.HistoryEventFieldList{l}})[0]
		}
		require.Equal(t, ua.StatusBadArgumentsMissing, do([]any{int32(9)}, p("Count")).StatusCode)
		require.Equal(t, []ua.StatusCode{ua.StatusBadNoEntryExists}, do([]any{nil, int32(9)}, p("EventId"), p("Count")).OperationResults)
		require.Equal(t, []ua.StatusCode{ua.StatusBadNoEntryExists}, do([]any{[]byte("none"), int32(9)}, p("EventId"), p("Count")).OperationResults)
		require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, do([]any{[]byte("r"), "x"}, p("EventId"), p("Count")).OperationResults)
		require.Equal(t, []ua.StatusCode{ua.StatusGoodDataIgnored}, do([]any{[]byte("r"), int32(8), int32(7)}, p("EventId"), p("Count"), p("Own")).OperationResults)
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, do([]any{[]byte("r"), int32(9)}, p("EventId"), p("Count")).OperationResults)
		var got *HistoricalEvent
		for _, ev := range allEvents(t, h, src) {
			if string(ev.EventID()) == "r" {
				require.Nil(t, got, "one event")
				got = ev
			}
		}
		require.Equal(t, int32(9), got.field("Count"))
		require.Equal(t, "s", got.field("Part/Serial"))
		require.Equal(t, uint16(5), got.field("Severity"))
		require.Nil(t, got.field("Own"))
	})

	t.Run("defaults of null values", func(t *testing.T) {
		do := func(perform ua.PerformUpdateType, typ *ua.NodeID, f *ua.EventFilter, values ...any) (*ua.HistoryUpdateResult, *ua.ResponseHeader) {
			l := &ua.HistoryEventFieldList{}
			var eventType any
			if typ != nil {
				eventType = typ
			}
			for _, v := range append([]any{[]byte("def"), eventType, evAt(9)}, values...) {
				l.EventFields = append(l.EventFields, ua.MustVariant(v))
			}
			req := &ua.HistoryUpdateRequest{RequestHeader: reqHeader(), HistoryUpdateDetails: []*ua.ExtensionObject{ua.NewExtensionObject(
				&ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: perform, Filter: f, EventData: []*ua.HistoryEventFieldList{l}})}}
			req.RequestHeader.ReturnDiagnostics = ua.OperationLevelAll
			resp, err := svc.HistoryUpdate(context.Background(), nil, req, 1)
			require.NoError(t, err)
			addDiagnostics(req, resp)
			hr := resp.(*ua.HistoryUpdateResponse)
			return hr.Results[0], hr.ResponseHeader
		}
		stored := func() *HistoricalEvent {
			var got *HistoricalEvent
			for _, ev := range allEvents(t, h, src) {
				if string(ev.EventID()) == "def" {
					require.Nil(t, got, "one event")
					got = ev
				}
			}
			require.NotNil(t, got)
			return got
		}
		head := [][]string{p("EventId"), p("EventType"), p("Time")}
		f := filter(append(head[:3:3], p("SourceNode"), p("SourceName"), p("ReceiveTime"), p("Message"), p("Severity"))...)
		for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
			r, _ := do(perform, base, f, nil, "x", evAt(2), nil, uint16(2))
			want := ua.StatusGoodEntryInserted
			if perform == ua.PerformUpdateTypeUpdate {
				want = ua.StatusGoodEntryReplaced
			}
			require.Equal(t, []ua.StatusCode{want}, r.OperationResults)
			ev := stored()
			require.Equal(t, "Source", ev.field("Message").(*ua.LocalizedText).Text, "the BrowseName of the notifier")
			require.Equal(t, evAt(2).UTC(), ev.field("ReceiveTime").(time.Time).UTC())
			require.Nil(t, ev.field("SourceNode"), "not specific to a Node")
		}
		// The source of the event; an empty text is no Message.
		r, _ := do(ua.PerformUpdateTypeUpdate, base, f, at("Part").ID(), nil, evAt(2), ua.NewLocalizedText(""), uint16(2))
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, r.OperationResults)
		require.Equal(t, "Part", stored().field("Message").(*ua.LocalizedText).Text)
		require.Equal(t, "Part", stored().field("SourceName"), "the DisplayName of the SourceNode")
		// Values that are given stay; a Replace keeps what it does not give.
		r, _ = do(ua.PerformUpdateTypeUpdate, base, f, nil, "x", evAt(2), ua.NewLocalizedText("text"), uint16(7))
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, r.OperationResults)
		r, _ = do(ua.PerformUpdateTypeReplace, base, f, nil, nil, nil, nil, nil)
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, r.OperationResults)
		require.Equal(t, "text", stored().field("Message").(*ua.LocalizedText).Text)
		require.Equal(t, uint16(7), stored().field("Severity"))

		// A field without a suitable default, also one of a name that has one.
		f = filter(append(head[:3:3], p("ReceiveTime"), p("Message"), p("Severity"), p("Part", "Serial"), p("Count"))...)
		for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
			before := len(allEvents(t, h, src))
			r, hdr := do(perform, e.machine.ID(), f, evAt(2), nil, uint16(2), nil, nil)
			require.Equal(t, ua.StatusOK, r.StatusCode)
			require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, r.OperationResults)
			d := hdr.Diagnostic(r.DiagnosticInfos[0])
			require.Equal(t, "6 7", d.SymbolicID)
			require.Equal(t, "Part/Serial Count", d.LocalizedText)
			require.Len(t, allEvents(t, h, src), before)
		}
		for _, tc := range []struct {
			notifier, typ *ua.NodeID
			field         *ua.QualifiedName
		}{
			{src.ID(), base, &ua.QualifiedName{Name: "Severity"}},
			{src.ID(), base, &ua.QualifiedName{Name: "EventType"}},
			{src.ID(), base, &ua.QualifiedName{NamespaceIndex: 1, Name: "Message"}},
			{ua.NewStringNodeID(9, "x"), base, &ua.QualifiedName{Name: "Message"}},
			{src.ID(), ua.NewStringNodeID(9, "x"), &ua.QualifiedName{Name: "ConditionName"}},
		} {
			v, ok := s.defaultField(nil, tc.notifier, tc.typ, []*ua.QualifiedName{tc.field})
			require.False(t, ok)
			require.Nil(t, v)
		}

		// The rule is for every field that is given, the times and the optional
		// ones too; none has a default that misleads.
		f = filter(append(head[:3:3], p("SourceNode"), p("SourceName"), p("ReceiveTime"), p("Message"), p("Severity"), p("LocalTime"))...)
		tz := ua.NewExtensionObject(&ua.TimeZoneDataType{Offset: 60})
		for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
			for _, tc := range []struct {
				values   []any
				ids, txt string
			}{
				{[]any{nil, "x", nil, nil, uint16(2), tz}, "5", "ReceiveTime"},
				{[]any{nil, nil, evAt(2), nil, uint16(2), tz}, "4", "SourceName"},
				{[]any{nil, "x", evAt(2), nil, nil, tz}, "7", "Severity"},
				{[]any{src.ID(), "x", evAt(2), nil, uint16(2), nil}, "8", "LocalTime"},
				{[]any{nil, nil, nil, nil, nil, nil}, "4 5 7 8", "SourceName ReceiveTime Severity LocalTime"},
			} {
				r, hdr := do(perform, base, f, tc.values...)
				require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, r.OperationResults, tc.txt)
				d := hdr.Diagnostic(r.DiagnosticInfos[0])
				require.Equal(t, tc.ids, d.SymbolicID)
				require.Equal(t, tc.txt, d.LocalizedText)
			}
			r, _ := do(ua.PerformUpdateTypeUpdate, base, f, src.ID(), "x", evAt(2), nil, uint16(2), tz)
			require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, r.OperationResults)
		}
		values["Time"] = nil
		r = update(ua.PerformUpdateTypeInsert, base, filter(mandatory...))
		values["Time"] = evAt(1)
		require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, r.OperationResults)
		// Nor has the EventType: whatever else is given.
		for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
			r, hdr := do(perform, nil, f, src.ID(), "x", evAt(2), nil, uint16(2), tz)
			require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, r.OperationResults)
			require.Equal(t, "1", hdr.Diagnostic(r.DiagnosticInfos[0]).SymbolicID)
			require.Equal(t, "EventType", hdr.Diagnostic(r.DiagnosticInfos[0]).LocalizedText)
		}
		// A null value of a field that is not stored is ignored.
		r, _ = do(ua.PerformUpdateTypeUpdate, base, filter(append(head[:3:3], p("ReceiveTime"), p("Message"), p("Severity"), p("Own"))...), evAt(2), nil, uint16(2), nil)
		require.Equal(t, []ua.StatusCode{ua.StatusGoodDataIgnored}, r.OperationResults)

		// A ReceiveTime that is left out and not configured has no default.
		enable(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{clause("Severity")}})
		r, _ = do(ua.PerformUpdateTypeUpdate, base, filter(append(head[:3:3], p("Severity"))...), uint16(3))
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, r.OperationResults)
		require.Nil(t, stored().field("ReceiveTime"))

		// The fields of a Condition.
		defer enable(nil)
		enable(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{clause("ConditionName"), clause("BranchId"), clause("InputNode"), clause("Retain")}})
		f = filter(append(head[:3:3], p("ConditionName"), p("BranchId"), p("InputNode"), p("Retain"))...)
		alarm := ua.NewNumericNodeID(0, id.AlarmConditionType)
		r, hdr := do(ua.PerformUpdateTypeUpdate, alarm, f, nil, nil, nil, nil)
		require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, r.OperationResults)
		require.Equal(t, "6", hdr.Diagnostic(r.DiagnosticInfos[0]).SymbolicID)
		r, _ = do(ua.PerformUpdateTypeUpdate, alarm, f, nil, nil, nil, true)
		require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, r.OperationResults)
		require.Equal(t, "AlarmConditionType", stored().field("ConditionName"))
		require.True(t, stored().field("BranchId").(*ua.NodeID).Equal(ua.NewTwoByteNodeID(0)))
		require.True(t, stored().field("InputNode").(*ua.NodeID).Equal(ua.NewTwoByteNodeID(0)))
	})

	t.Run("SourceNode and SourceName", func(t *testing.T) {
		defer enable(nil)
		defer s.SetHistorian(h)
		values["SourceNode"], values["SourceName"] = src.ID(), "x"
		missing := func(want ua.StatusCode, fields ...string) {
			t.Helper()
			sel := min[:2:2]
			for _, f := range fields {
				sel = append(sel, p(f))
			}
			for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
				r := update(perform, e.machine.ID(), filter(sel...))
				require.Equal(t, want, r.StatusCode, "%v %v", perform, fields)
				if want == ua.StatusOK {
					require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, r.OperationResults)
				}
			}
		}
		// Recommended only (§6.9.4.2), also where the filter stores them.
		enable(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{clause("SourceNode"), clause("SourceName")}})
		missing(ua.StatusOK)
		missing(ua.StatusOK, "SourceNode")
		missing(ua.StatusOK, "SourceName")
		enable(nil)
		// The provider of the history names them.
		s.SetHistorian(&fieldsProvider{Historian: h, typ: e.machine.ID(), fields: []string{"SourceNode", "SourceName"}})
		missing(ua.StatusBadArgumentsMissing)
		missing(ua.StatusBadArgumentsMissing, "SourceNode")
		missing(ua.StatusOK, "SourceNode", "SourceName")

		// Not where the filter does not store what the provider names, as SourceName.
		enable(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{clause("SourceNode")}})
		missing(ua.StatusBadArgumentsMissing)
		missing(ua.StatusOK, "SourceNode")

		// Which SourceNodes are valid.
		s.SetHistorian(h)
		enable(nil)
		method := e.node("AMethod", ua.NodeClassMethod, nil)
		view := e.node("AView", ua.NodeClassView, nil)
		typ := e.node("AType", ua.NodeClassObjectType, nil)
		sourceType := e.node("ASourceType", ua.NodeClassObjectType, nil)
		src.AddRef(sourceType, id.HasEventSource, true)
		audit := ua.NewNumericNodeID(0, id.AuditEventType)
		for _, tc := range []struct {
			name   string
			node   any
			typ    *ua.NodeID
			fields [][]string
			want   ua.StatusCode
		}{
			{"Object", src.ID(), base, mandatory, ua.StatusGoodEntryInserted},
			{"Variable", at("Part").ID(), base, mandatory, ua.StatusGoodEntryInserted},
			{"Method", method.ID(), base, mandatory, ua.StatusGoodEntryInserted},
			{"View", view.ID(), base, mandatory, ua.StatusGoodEntryInserted},
			{"null", ua.NewTwoByteNodeID(0), base, mandatory, ua.StatusGoodEntryInserted},
			{"unknown", ua.NewStringNodeID(9, "nope"), base, mandatory, ua.StatusBadSourceNodeIDInvalid},
			{"type", typ.ID(), base, mandatory, ua.StatusBadSourceNodeIDInvalid},
			{"type with HasEventSource", sourceType.ID(), base, mandatory, ua.StatusGoodEntryInserted},
			{"wrong type", "x", base, mandatory, ua.StatusBadInvalidArgument},
		} {
			values["SourceNode"] = tc.node
			r := update(ua.PerformUpdateTypeInsert, tc.typ, filter(append(tc.fields[:len(tc.fields):len(tc.fields)], p("SourceNode"))...))
			require.Equal(t, []ua.StatusCode{tc.want}, r.OperationResults, tc.name)
		}
		require.True(t, s.isEventSource(typ.ID(), audit), "the Node that was changed")
		require.True(t, s.isEventSource(typ.ID(), nil))
	})

	t.Run("an EventId is generated", func(t *testing.T) {
		for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
			before := map[string]bool{}
			for _, ev := range allEvents(t, h, src) {
				before[string(ev.EventID())] = true
			}
			require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, update(perform, base, filter(mandatory...)).OperationResults)
			after := 0
			for _, ev := range allEvents(t, h, src) {
				if !before[string(ev.EventID())] {
					require.Len(t, ev.EventID(), 16)
					after++
				}
			}
			require.Equal(t, 1, after)
		}
	})
}

func allEvents(t *testing.T, h *Historian, n *Node) []*HistoricalEvent {
	t.Helper()
	events, _, st := h.ReadEvents(n.ID(), evAt(-1000), evAt(1000), 0, nil, nil)
	require.Equal(t, ua.StatusOK, st)
	return events
}
