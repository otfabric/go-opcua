// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// This file holds the data-change side of the MonitoredItem Service Set:
// the DataChangeFilter (Part 4 §7.22.2, Part 8 §7.2), the sampling interval
// (Part 4 §5.13.1.2) and the per-item IndexRange.
//
// Design. The server is exception based: the address space tells the
// MonitoredItemService that a node changed (ChangeNotification) and the
// service then samples the monitored items of that node. Nothing polls.
//
//   - Sampling interval 0 is the fastest supported "interval" and means
//     exactly that exception-based model: every change is sampled when it
//     happens (Part 4 §5.13.1.2).
//   - With a sampling interval T > 0 an item is sampled at most once per T.
//     A change that arrives when the item was last sampled at least T ago is
//     sampled right away, so a slowly changing value is reported without
//     added latency. A change that arrives earlier only marks the item as due
//     at lastSample+T; when that moment comes the then-current value is
//     sampled, which is the latest value of that interval.
//   - Due items of the whole service share one timer (armed for the earliest
//     due time, and only while something is due). There is no goroutine or
//     ticker per monitored item or per subscription, so a million idle items
//     cost nothing. They are in a queue by due time (due_queue.go).
//   - Samples that ask no code of the application are taken in batches of
//     sampleBatch: the values are read without Mu and the samples ended with
//     Mu taken once. The items of a batch count their interval from the same
//     moment, after the last of them was read, and so become due together.
//
// Every sample runs through the item's filter and is compared with the last
// value that was queued for that item ("last cached value", §7.22.2).

// Sampling interval revision policy, in milliseconds.
const (
	// minSamplingIntervalMS is the shortest cyclic sampling interval. Shorter
	// positive requests are revised up to it; 0 selects exception-based
	// sampling instead.
	minSamplingIntervalMS = 1.0
	maxSamplingIntervalMS = maxPublishingIntervalMS
)

// reviseSamplingInterval applies Part 4 §5.13.1.2 / §7.21 to a requested
// sampling interval. publishingMS is the publishing interval of the
// subscription, used when the client asks for the default (a negative value).
func reviseSamplingInterval(requestedMS, publishingMS float64) float64 {
	switch {
	case math.IsNaN(requestedMS) || requestedMS < 0:
		requestedMS = publishingMS
	case requestedMS == 0:
		// Fastest practical rate: exception based, every change is sampled.
		return 0
	}
	if requestedMS < minSamplingIntervalMS {
		return minSamplingIntervalMS
	}
	if requestedMS > maxSamplingIntervalMS {
		return maxSamplingIntervalMS
	}
	return requestedMS
}

// dataChangeFilter is a validated DataChangeFilter.
//
// The zero value is the default filter, STATUS_VALUE without a deadband.
type dataChangeFilter struct {
	// statusOnly is the STATUS trigger, timestamp the STATUS_VALUE_TIMESTAMP
	// trigger; neither is STATUS_VALUE.
	statusOnly bool
	timestamp  bool
	// hasDeadband is set for an Absolute or Percent deadband; deadband is
	// then the absolute change that has to be exceeded (a Percent deadband
	// is resolved against the EURange when the filter is validated).
	hasDeadband bool
	deadband    float64
	// unchecked is the DataChangeFilter whose deadband is not checked
	// against the Variable yet; see resolveFilter.
	unchecked *ua.DataChangeFilter
}

// defaultDataChangeFilter is what applies when the client sends no filter:
// "STATUS_VALUE is the default reporting behaviour" (Part 4 §7.22.2).
func defaultDataChangeFilter() dataChangeFilter {
	return dataChangeFilter{}
}

// sampleState is what the filter remembers of the last queued sample.
type sampleState struct {
	status   ua.StatusCode
	value    *ua.Variant
	sourceTS time.Time
}

func stateOf(dv *ua.DataValue) sampleState {
	if dv == nil {
		return sampleState{}
	}
	return sampleState{status: dv.Status, value: dv.Value, sourceTS: dv.SourceTimestamp}
}

// changed reports whether cur has to be reported given the last queued sample.
func (f dataChangeFilter) changed(last, cur sampleState) bool {
	// "Deadband is ignored if the status of the data item changes."
	if last.status != cur.status {
		return true
	}
	if f.statusOnly {
		return false
	}
	deadband := 0.0
	if f.hasDeadband {
		deadband = f.deadband
	}
	if variantChanged(last.value, cur.value, deadband) {
		return true
	}
	// "If a Deadband filter is specified, this trigger has the same
	// behaviour as STATUS_VALUE" (Part 4 §7.10).
	if f.timestamp && !f.hasDeadband {
		return !last.sourceTS.Equal(cur.sourceTS)
	}
	return false
}

// isNumericType reports whether t is one of the built-in Number types a
// deadband can be applied to.
func isNumericType(t ua.TypeID) bool {
	// SByte, Byte, Int16, UInt16, Int32, UInt32, Int64, UInt64, Float and
	// Double are the built-in types 2 to 11 (Part 6 §5.1.2).
	return t >= ua.TypeIDSByte && t <= ua.TypeIDDouble
}

// variantChanged compares two values. Numeric scalars and arrays are compared
// element by element against the deadband (0 = any change): a change is
// reported when any element moved by more than the deadband or when the
// array's size or dimensions changed. Everything else is compared for
// equality.
func variantChanged(a, b *ua.Variant, deadband float64) bool {
	if a == nil || b == nil {
		return (a == nil) != (b == nil)
	}
	if a.Type() != b.Type() {
		return true
	}
	av, bv := a.Value(), b.Value()
	if a.ArrayDimensions() == nil && b.ArrayDimensions() == nil {
		if changed, ok := scalarChanged(av, bv, deadband); ok {
			return changed
		}
	}
	if isNumericType(a.Type()) {
		if !slices.Equal(a.ArrayDimensions(), b.ArrayDimensions()) {
			return true
		}
		return numericChanged(reflect.ValueOf(av), reflect.ValueOf(bv), deadband)
	}
	return !reflect.DeepEqual(av, bv)
}

// scalarChanged is variantChanged for the values of the most common scalar
// types, without reflection; ok is false for any other.
func scalarChanged(a, b any, deadband float64) (changed, ok bool) {
	switch x := a.(type) {
	case float64:
		if y, same := b.(float64); same {
			return floatChanged(x, y, deadband), true
		}
	case float32:
		if y, same := b.(float32); same {
			return floatChanged(float64(x), float64(y), deadband), true
		}
	case int32:
		if y, same := b.(int32); same {
			return math.Abs(float64(x)-float64(y)) > deadband, true
		}
	case uint32:
		if y, same := b.(uint32); same {
			return math.Abs(float64(x)-float64(y)) > deadband, true
		}
	case bool:
		if y, same := b.(bool); same {
			return x != y, true
		}
	case string:
		if y, same := b.(string); same {
			return x != y, true
		}
	}
	return false, false
}

// floatChanged reports whether y is more than the deadband away from x.
func floatChanged(x, y, deadband float64) bool {
	if math.IsNaN(x) || math.IsNaN(y) {
		// Entering or leaving NaN is one change; staying NaN is none
		// (Part 4 §7.10).
		return math.IsNaN(x) != math.IsNaN(y)
	}
	if x == y {
		return false // also covers equal infinities
	}
	return math.Abs(x-y) > deadband
}

// numericChanged walks scalars and (nested) slices of Go numbers.
func numericChanged(a, b reflect.Value, deadband float64) bool {
	for a.Kind() == reflect.Interface {
		a = a.Elem()
	}
	for b.Kind() == reflect.Interface {
		b = b.Elem()
	}
	if a.Kind() != b.Kind() {
		return true
	}
	switch a.Kind() {
	case reflect.Slice, reflect.Array:
		if a.Len() != b.Len() {
			return true
		}
		for i := 0; i < a.Len(); i++ {
			if numericChanged(a.Index(i), b.Index(i), deadband) {
				return true
			}
		}
		return false
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Int:
		x, y := a.Int(), b.Int()
		if x < y {
			x, y = y, x
		}
		// The difference of two int64 always fits a uint64, so large values
		// that differ by little are not lost to float64 rounding.
		return float64(uint64(x)-uint64(y)) > deadband
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uint:
		x, y := a.Uint(), b.Uint()
		if x < y {
			x, y = y, x
		}
		return float64(x-y) > deadband
	case reflect.Float32, reflect.Float64:
		return floatChanged(a.Float(), b.Float(), deadband)
	default:
		return !reflect.DeepEqual(a.Interface(), b.Interface())
	}
}

// parseDataChangeFilter validates the filter of a data monitored item and
// returns the filter to apply. The status codes are those of Part 4
// §5.13.2.4 and Part 8 §7.2. The deadband of an item the user may not read
// (denied) is checked against the Variable when the user may.
func (s *MonitoredItemService) parseDataChangeFilter(rv *ua.ReadValueID, eo *ua.ExtensionObject, denied bool) (dataChangeFilter, ua.StatusCode) {
	f, st := uncheckedDataChangeFilter(rv, eo)
	if st != ua.StatusOK || f.unchecked == nil || denied {
		return f, st
	}
	return s.resolveDeadband(rv, f)
}

// uncheckedDataChangeFilter is parseDataChangeFilter without the checks that
// depend on the Variable: those of a deadband, which are left to
// resolveDeadband.
func uncheckedDataChangeFilter(rv *ua.ReadValueID, eo *ua.ExtensionObject) (dataChangeFilter, ua.StatusCode) {
	def := defaultDataChangeFilter()
	if eo == nil || eo.Value == nil {
		return def, ua.StatusOK
	}
	var f *ua.DataChangeFilter
	switch v := eo.Value.(type) {
	case *ua.DataChangeFilter:
		f = v
	case ua.DataChangeFilter:
		f = &v
	case *ua.EventFilter, ua.EventFilter:
		// An EventFilter only goes with the EventNotifier attribute.
		return def, ua.StatusBadFilterNotAllowed
	case *ua.AggregateFilter, ua.AggregateFilter:
		// The services hand an AggregateFilter to newAggregateItem; this
		// parser has no DataChangeFilter for it.
		return def, ua.StatusBadMonitoredItemFilterUnsupported
	default:
		return def, ua.StatusBadMonitoredItemFilterInvalid
	}
	if f == nil {
		return def, ua.StatusOK
	}
	// A DataChangeFilter is defined for the Value attribute only.
	if rv.AttributeID != ua.AttributeIDValue {
		return def, ua.StatusBadFilterNotAllowed
	}
	var out dataChangeFilter
	switch f.Trigger {
	case ua.DataChangeTriggerStatus:
		out.statusOnly = true
	case ua.DataChangeTriggerStatusValue:
	case ua.DataChangeTriggerStatusValueTimestamp:
		out.timestamp = true
	default:
		return def, ua.StatusBadMonitoredItemFilterInvalid
	}
	switch ua.DeadbandType(f.DeadbandType) {
	case ua.DeadbandTypeNone:
		return out, ua.StatusOK
	case ua.DeadbandTypeAbsolute, ua.DeadbandTypePercent:
	default:
		return def, ua.StatusBadMonitoredItemFilterInvalid
	}

	percent := ua.DeadbandType(f.DeadbandType) == ua.DeadbandTypePercent
	if math.IsNaN(f.DeadbandValue) || f.DeadbandValue < 0 || (percent && f.DeadbandValue > 100) {
		return def, ua.StatusBadDeadbandFilterInvalid
	}
	out.unchecked = f
	return out, ua.StatusOK
}

// resolveDeadband returns the filter out with the deadband of its unchecked
// DataChangeFilter, checked against the Variable.
func (s *MonitoredItemService) resolveDeadband(rv *ua.ReadValueID, out dataChangeFilter) (dataChangeFilter, ua.StatusCode) {
	def, f := defaultDataChangeFilter(), out.unchecked
	// "This parameter applies only to Variables with any Number data type."
	if !s.hasNumericDataType(rv.NodeID) {
		return def, ua.StatusBadFilterNotAllowed
	}
	out.unchecked = nil
	out.hasDeadband = true
	out.deadband = f.DeadbandValue
	if ua.DeadbandType(f.DeadbandType) == ua.DeadbandTypePercent {
		// Part 8 §7.2: the deadband is a percentage of the EURange, so it is
		// only available for items that have that property (AnalogItemType).
		r := s.euRange(rv.NodeID)
		if r == nil {
			return def, ua.StatusBadMonitoredItemFilterUnsupported
		}
		out.deadband = f.DeadbandValue / 100 * math.Abs(r.High-r.Low)
	}
	return out, ua.StatusOK
}

// hasNumericDataType reports whether the Value of the variable is a Number:
// its DataType attribute is a built-in number or a subtype of Number. When the
// data type is not known or as vague as BaseDataType (for instance in a
// MapNamespace) the current value decides.
func (s *MonitoredItemService) hasNumericDataType(nodeid *ua.NodeID) bool {
	srv := s.SubService.srv
	ns, err := srv.space(int(nodeid.Namespace()))
	if err != nil {
		return false
	}
	var dt *ua.NodeID
	if dv := ns.Attribute(nodeid, ua.AttributeIDDataType); dv != nil && dv.Status == ua.StatusOK && dv.Value != nil {
		switch v := dv.Value.Value().(type) {
		case *ua.NodeID:
			dt = v
		case *ua.ExpandedNodeID:
			if v != nil {
				dt = v.NodeID
			}
		}
	}
	vague := dt == nil || (dt.Namespace() == 0 && (dt.IntID() == 0 || dt.IntID() == id.BaseDataType))
	if !vague {
		// TypeID is a byte: compare the identifier before narrowing it, or an
		// identifier such as DiagnosticsLevel (19723 = 0x4D0B) would pass as
		// the built-in Double (11).
		if dt.Namespace() == 0 && dt.IntID() <= uint32(ua.TypeIDDouble) && isNumericType(ua.TypeID(dt.IntID())) {
			return true
		}
		return srv.isSubtypeOf(dt, ua.NewNumericNodeID(0, id.Number))
	}
	dv := ns.Attribute(nodeid, ua.AttributeIDValue)
	return dv != nil && dv.Value != nil && isNumericType(dv.Value.Type())
}

// euRange returns the value of the EURange property of the node, or nil when
// it has none.
func (s *MonitoredItemService) euRange(nodeid *ua.NodeID) *ua.Range {
	srv := s.SubService.srv
	ns, err := srv.space(int(nodeid.Namespace()))
	if err != nil {
		return nil
	}
	res := ns.Browse(&ua.BrowseDescription{
		NodeID:          nodeid,
		BrowseDirection: ua.BrowseDirectionForward,
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HasProperty),
		IncludeSubtypes: true,
		ResultMask:      uint32(ua.BrowseResultMaskAll),
	})
	if res == nil {
		return nil
	}
	for _, ref := range res.References {
		if ref == nil || ref.NodeID == nil || ref.NodeID.NodeID == nil ||
			ref.BrowseName == nil || ref.BrowseName.Name != "EURange" {
			continue
		}
		target := ref.NodeID.NodeID
		tns, err := srv.space(int(target.Namespace()))
		if err != nil {
			continue
		}
		dv := tns.Attribute(target, ua.AttributeIDValue)
		if dv == nil || dv.Value == nil {
			continue
		}
		switch v := dv.Value.Value().(type) {
		case *ua.ExtensionObject:
			if v == nil {
				continue
			}
			switch r := v.Value.(type) {
			case *ua.Range:
				if r != nil {
					return r
				}
			case ua.Range:
				return &r
			}
		case *ua.Range:
			if v != nil {
				return v
			}
		}
	}
	return nil
}

// readSample reads the monitored attribute of an item, reduced to the item's
// IndexRange. The result is a private copy.
func (s *MonitoredItemService) readSample(item *MonitoredItem) *ua.DataValue {
	return s.readBoundSample(item, &decisionBinding{})
}

// readBoundSample is readSample of the Node that the decision bound allowed
// the read of, not of another that took its NodeId meanwhile.
func (s *MonitoredItemService) readBoundSample(item *MonitoredItem, bound *decisionBinding) *ua.DataValue {
	rv := item.Req.ItemToMonitor
	ns, err := s.SubService.srv.space(int(rv.NodeID.Namespace()))
	if err != nil {
		s.SubService.srv.cfg.logger.Warn("error getting namespace", "namespace", rv.NodeID.Namespace(), "error", err)
		return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBad}
	}
	ns = bound.boundTo(ns, 0)
	dv := ns.Attribute(rv.NodeID, rv.AttributeID)
	if dv == nil {
		return nil
	}
	if item.Sub != nil && s.SubService.srv.readsSession(rv.NodeID, rv.AttributeID) {
		sess, _ := item.Sub.sessionChannel()
		srv, in := s.SubService.srv, dv
		out := make(chan *ua.DataValue, 1)
		d := srv.decideOffWorker(sess, "the user attributes of a monitored item", func(ctx context.Context) ua.StatusCode {
			out <- srv.forSession(ctx, sess, ns, rv.NodeID, rv.AttributeID, in)
			return ua.StatusOK
		})
		if d.exited {
			srv.itemExited(item, "the user attributes of a monitored item")
		}
		if d.st != ua.StatusOK {
			return deniedValue(d.st)
		}
		dv = <-out
	}
	// Copy so timestamp filtering / overflow bits do not mutate the node store.
	cp := *dv
	if item.indexRange == "" || cp.Value == nil {
		return &cp
	}
	sliced, st := ua.SliceVariantRead(cp.Value, item.indexRange)
	if st != ua.StatusOK {
		// The array may grow into the range later, so the item stays alive
		// and reports the status instead (Part 4 §5.13.2.4,
		// Bad_IndexRangeNoData).
		cp.Value = nil
		cp.EncodingMask &^= ua.DataValueValue
		cp.EncodingMask |= ua.DataValueStatusCode
		cp.Status = st
		return &cp
	}
	cp.Value = detached(sliced)
	return &cp
}

// itemSample is one sample of a data item: begun with Mu held, read without
// (the value function of the application may be slow, and every session
// waits for Mu) and ended with it.
type itemSample struct {
	item  *MonitoredItem
	now   time.Time
	force bool
	seq   uint64
	// readAt is when the read of the value began and readEnd when it was
	// there, dv the value.
	readAt, readEnd time.Time
	dv              *ua.DataValue
	// n is a Notification with dv as its Value that was made with it, nil if
	// there is none.
	n *ua.MonitoredItemNotification
	// access is the status of reading the item: anything but StatusOK
	// denies it, and dv is no value.
	access ua.StatusCode
	// What ModifyMonitoredItems changes, as it was when the sample began: new
	// parameters apply to the samples begun after them.
	filter             dataChangeFilter
	clientHandle       uint32
	timestampsToReturn ua.TimestampsToReturn
}

// takeSample reads the sample p and ends it, unless the item was deleted or
// disabled meanwhile. The sample of an item that may not be read is the
// status (monitored_item_access.go). Caller must not hold s.Mu.
func (s *MonitoredItemService) takeSample(p itemSample) {
	p.readAt = time.Now()
	defer func() {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		s.endRead(&p)
	}()
	s.readItem(&p)
}

// readItem reads the value of p, or finds why it is not read; p.readEnd stays
// zero when the value function ends the call. Caller must not hold s.Mu.
func (s *MonitoredItemService) readItem(p *itemSample) {
	if s.readKept(p) {
		p.readEnd = time.Now()
		return
	}
	var bound decisionBinding
	switch p.access, bound = s.boundItemAccess(p.item, accessOnSample); {
	case p.access != ua.StatusOK:
		p.dv = deniedValue(p.access)
	case !s.resolveFilter(p):
	default:
		p.dv = s.readBoundSample(p.item, &bound)
	}
	p.readEnd = time.Now()
}

// readKept reads the value of p if a kept decision allows it (access_cache.go)
// and it is a whole Value that the server has: what readItem reads then,
// without looking up the Node or asking anybody. It reports false, and has
// done nothing, otherwise.
func (s *MonitoredItemService) readKept(p *itemSample) bool {
	item := p.item
	if item.Sub == nil || item.exited.Load() || item.indexRange != "" || p.filter.unchecked != nil ||
		item.Req.ItemToMonitor.AttributeID != ua.AttributeIDValue {
		return false
	}
	sess, sc := item.Sub.access()
	k := s.SubService.srv.keptAccessOf(item, sess, sc)
	if k == nil || k.st != ua.StatusOK {
		return false
	}
	dv := k.facts.node.n.storedValue()
	if dv == nil {
		return false
	}
	// The copy that readBoundSample makes, with its Notification.
	x := &struct {
		n  ua.MonitoredItemNotification
		dv ua.DataValue
	}{dv: *dv}
	x.n = ua.MonitoredItemNotification{ClientHandle: p.clientHandle, Value: &x.dv}
	p.dv, p.n = &x.dv, &x.n
	return true
}

// beginRead begins a sample whose value is read without s.Mu; takeSample or
// abandonSamples ends it. force skips the filter; it is used for the first
// sample of an item, which is always reported. Caller must hold s.Mu.
func (s *MonitoredItemService) beginRead(item *MonitoredItem, now time.Time, force bool) itemSample {
	item.reading++
	return s.beginSample(item, now, force)
}

// endRead ends the sample p of beginRead; p.readEnd is zero when its value was
// not read. Caller must hold s.Mu.
func (s *MonitoredItemService) endRead(p *itemSample) {
	item := p.item
	item.reading--
	if s.Items[item.ID] != item || item.Mode == ua.MonitoringModeDisabled {
		return
	}
	if !p.readAt.IsZero() && p.seq == item.sampleSeq {
		// The sampling interval separates the times the values are read,
		// not those at which the samples are begun.
		item.lastSampled = p.readAt
	}
	if !p.readEnd.IsZero() {
		s.endSample(p)
	}
	if item.resample && item.reading == 0 {
		item.resample = false
		s.deferSample(item, item.lastSampled.Add(item.samplingInterval))
	}
}

// abandonSamples ends samples of beginRead whose values are not read. Caller
// must not hold s.Mu.
func (s *MonitoredItemService) abandonSamples(ps []itemSample) {
	if len(ps) == 0 {
		return
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()
	for i := range ps {
		s.endRead(&ps[i])
	}
}

// takeSampleSafe is takeSample that survives a panic of the value function.
// what says what is sampled, for the log. A value function or an
// AccessController that ends the goroutine (runtime.Goexit) fails the item:
// it reports Bad_InternalError with its next sample, which is due at once.
func (s *MonitoredItemService) takeSampleSafe(p itemSample, what string) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.SubService.srv.cfg.logger, what, r)
		} else if !returned {
			s.SubService.srv.itemExited(p.item, what)
			s.resumeSamples(p.item, nil)
		}
	}()
	s.takeSample(p)
	returned = true
}

// resumeSamples has the samples of the items of ps, which were begun and not
// taken, and that of item, whose sample ended, taken again at once: the
// goroutine that took them ended (runtime.Goexit). Caller must not hold s.Mu.
func (s *MonitoredItemService) resumeSamples(item *MonitoredItem, ps []itemSample) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	now := time.Now()
	for i := range ps {
		s.endRead(&ps[i])
		s.resume(ps[i].item, now)
	}
	if item != nil {
		s.resume(item, now)
	}
}

// resume has a sample of item taken at now, if it is still sampled. Caller
// must hold s.Mu.
func (s *MonitoredItemService) resume(item *MonitoredItem, now time.Time) {
	if s.Items[item.ID] == item && item.Mode != ua.MonitoringModeDisabled {
		s.deferSample(item, now)
	}
}

// resolveFilter checks the deadband of p that was accepted unchecked because
// the user could not read the item, now that the user can. A deadband the
// Variable does not allow is the sample instead of a value: the status that
// CreateMonitoredItems did not tell (monitored_item_access.go). Caller must
// not hold s.Mu.
func (s *MonitoredItemService) resolveFilter(p *itemSample) bool {
	unchecked := p.filter.unchecked
	if unchecked == nil {
		return true
	}
	f, st := s.resolveDeadband(p.item.Req.ItemToMonitor, p.filter)
	if st != ua.StatusOK {
		p.dv = deniedValue(st)
		return false
	}
	p.filter = f
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if p.item.filter.unchecked == unchecked {
		p.item.filter = f
	}
	return true
}

// beginSample begins a sample of a data item. Caller must hold s.Mu.
func (s *MonitoredItemService) beginSample(item *MonitoredItem, now time.Time, force bool) itemSample {
	// This sample is the one a postponed sample was waiting for. Leaving the
	// postponed one pending would sample the item a second time within the
	// same sampling interval: a change can arrive after the interval ended
	// but before the sampler timer got to run.
	if s.due.has(item) {
		s.cancelDeferredSample(item)
	}
	item.lastSampled = now
	item.sampleSeq++
	return itemSample{
		item: item, now: now, force: force, seq: item.sampleSeq,
		filter:             item.filter,
		clientHandle:       item.Req.RequestedParameters.ClientHandle,
		timestampsToReturn: item.timestampsToReturn,
	}
}

// endSample queues the sample p when the filter lets its value through. A
// sample that a later one of the item overtook is dropped: its
// value is the older. Caller must hold s.Mu.
func (s *MonitoredItemService) endSample(p *itemSample) {
	item, now, dv := p.item, p.now, p.dv
	if p.seq <= item.sampleDone {
		return
	}
	item.sampleDone = p.seq
	item.setAccess(p.access, now)
	if item.agg != nil && p.access == ua.StatusOK {
		// An aggregate item calculates from its samples instead of
		// reporting them (monitored_item_aggregate.go).
		item.record(dv, now)
		return
	}
	cur := stateOf(dv)
	if !p.force && item.hasLast && !p.filter.changed(item.last, cur) {
		return
	}
	if item.starves(dv) {
		// The value is read again when there may be room for it.
		dv = starvedValue(dv)
		cur = stateOf(dv)
		s.deferSample(item, now.Add(max(starvedRetry, item.samplingInterval)))
		if !p.force && item.hasLast && item.last.status == cur.status && item.last.value == nil {
			return
		}
		item.Sub.limitHit(limQueueStarved)
	}

	if !p.readEnd.IsZero() && dv != nil && dv.ServerTimestamp.IsZero() {
		// The time of the read: this call may have waited for Mu since.
		dv.ServerTimestamp = p.readEnd
		dv.EncodingMask |= ua.DataValueServerTimestamp
	}
	_ = ua.ApplyTimestampsToReturn(dv, p.timestampsToReturn)
	val := p.n
	if val == nil || val.Value != dv {
		val = &ua.MonitoredItemNotification{ClientHandle: p.clientHandle, Value: dv}
	}
	item.forgetLast() // it needs no room any more
	item.enqueue(val)
	item.setLast(cur)
	s.triggerLocked(item)
	if item.Mode == ua.MonitoringModeReporting {
		item.Sub.notifySample(val)
	}
}

// deferSample marks the item as due for a sample at the given time and makes
// sure the sampler timer fires by then. Caller must hold s.Mu.
func (s *MonitoredItemService) deferSample(item *MonitoredItem, due time.Time) {
	if !s.due.has(item) {
		s.due.add(item, due)
	}
	s.armSampler(item.sampleDue)
}

// cancelDeferredSample forgets the postponed sample of an item, if any, and
// stops the sampler timer when no postponed sample is left: an idle service
// keeps no timer armed. Caller must hold s.Mu.
func (s *MonitoredItemService) cancelDeferredSample(item *MonitoredItem) {
	if item == nil {
		return
	}
	s.due.remove(item)
	s.stopSamplerIfIdle()
}

// stopSamplerIfIdle stops the sampler timer when nothing is due. Caller must
// hold s.Mu.
func (s *MonitoredItemService) stopSamplerIfIdle() {
	if s.due.len() != 0 || s.samplerAt.IsZero() {
		return
	}
	s.samplerAt = time.Time{}
	if s.sampler != nil {
		// A callback that already fired finds nothing due.
		s.sampler.Stop()
	}
}

// armSampler (re)arms the one sampler timer of the service so that it fires
// no later than due. While the sampler takes samples it looks for what is due
// itself, and the timer stays as it is. Caller must hold s.Mu.
func (s *MonitoredItemService) armSampler(due time.Time) {
	if s.sampling {
		return
	}
	if !s.samplerAt.IsZero() && !due.Before(s.samplerAt) {
		if !s.samplerLate || s.due.short == 0 {
			return // already armed early enough
		}
		due = s.samplerAt
	}
	s.setSampler(due)
}

// setSampler makes the sampler timer fire at at, or up to samplerSlack later
// while no item with a short sampling interval waits. Caller must hold s.Mu.
func (s *MonitoredItemService) setSampler(at time.Time) {
	s.samplerAt = at
	d := max(time.Until(at), 0)
	if s.samplerLate = s.due.short == 0; s.samplerLate {
		// A whole number of milliseconds.
		d = (d + samplerSlack - 1).Truncate(samplerSlack)
	}
	if s.sampler == nil {
		s.sampler = time.AfterFunc(d, s.runSampler)
		return
	}
	s.sampler.Reset(d)
}

const (
	// sampleBatch is how many samples the sampler takes with Mu held once to
	// begin and once to end them: Mu is not held for long.
	sampleBatch = 256
	// samplerGuard is the time after which the sampler timer fires although
	// the sampler takes samples: another one then goes on with what is due
	// should that one be held up, by a logger that does not return.
	samplerGuard = 10 * time.Millisecond
	// samplerSlack is how much later than the first item is due the sampler
	// timer may fire: the items that are due until then are sampled together,
	// instead of the timer firing for each of them. The sampling interval is a
	// "best effort" rate (Part 4 §5.13.1.2). It is no more than a hundredth of
	// the sampling interval: with an item below minSlackInterval waiting, the
	// timer has none.
	samplerSlack     = time.Millisecond
	minSlackInterval = 100 * samplerSlack
)

// runSampler is the callback of the sampler timer: it samples every item that
// is due and re-arms the timer for the next one.
func (s *MonitoredItemService) runSampler() {
	s.samplerRuns.Add(1)
	defer s.samplerRuns.Add(-1)
	batch := s.sampleBuffer()
	defer func() { s.endSampling(batch) }()
	for fired := true; ; fired = false {
		var alone bool
		if batch, alone = s.beginDueSamples(batch[:0], fired); len(batch) == 0 {
			return
		}
		// Samples that ask the application go to the stages of their
		// subscriptions: the sampler never waits on the application for a
		// value.
		own := s.stageSamples(batch)
		if !alone {
			// It may wait for a decision: the timer is armed for the others.
			s.takeSamples(own, "sampling monitored items")
			return
		}
		s.takeBatch(own, "sampling monitored items")
		clear(batch)
	}
}

// sampleBuffer returns the buffer of the sampler, or a new one while another
// callback has it.
func (s *MonitoredItemService) sampleBuffer() []itemSample {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	b := s.batch
	s.batch = nil
	return b
}

// endSampling ends a run of the sampler that began batch last: the timer is
// armed for what is due next, and stopped when nothing is.
func (s *MonitoredItemService) endSampling(batch []itemSample) {
	clear(batch)
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.batch = batch[:0]
	s.sampling = false
	if next := s.due.next(); !next.IsZero() {
		s.setSampler(next)
		return
	}
	s.stopSamplerIfIdle()
}

// beginDueSamples begins samples that are due and appends them to batch. fired
// tells that the sampler timer did. With alone no decision about them is the
// application's: they are at most sampleBatch, and the caller looks for more
// that is due when it has taken them. Otherwise the timer is armed for the next
// one.
func (s *MonitoredItemService) beginDueSamples(batch []itemSample, fired bool) (_ []itemSample, alone bool) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	if fired {
		s.samplerAt = time.Time{}
	}
	alone = !s.SubService.srv.asksApplication()
	now := time.Now()
	for !alone || len(batch) < sampleBatch {
		item := s.due.take(now)
		if item == nil {
			break
		}
		if s.Items[item.ID] != item || item.Mode == ua.MonitoringModeDisabled {
			continue
		}
		if item.reading > 0 {
			item.resample = true
			continue
		}
		batch = append(batch, s.beginRead(item, now, false))
	}
	s.sampling = alone
	switch next := s.due.next(); {
	case !alone && !next.IsZero():
		s.armSampler(next)
	case alone && s.samplerAt.Before(now.Add(samplerGuard/2)):
		s.setSampler(now.Add(samplerGuard))
	}
	return batch, alone
}

// takeBatch takes the samples ps, whose items ask no code of the application.
// A read that panics fails its item alone. Caller must not hold s.Mu.
func (s *MonitoredItemService) takeBatch(ps []itemSample, what string) {
	read := 0
	defer func() {
		// The goroutine ends (runtime.Goexit) while the read-th value is read.
		if read < len(ps) {
			s.SubService.srv.itemExited(ps[read].item, what)
			s.endBatch(ps[:read])
			s.resumeSamples(nil, ps[read:])
		}
	}()
	for ; read < len(ps); read++ {
		s.readItemSafe(&ps[read], what)
	}
	s.endBatch(ps)
}

// readItemSafe is readItem that survives a panic.
func (s *MonitoredItemService) readItemSafe(p *itemSample, what string) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.SubService.srv.cfg.logger, what, r)
		}
	}()
	s.readItem(p)
}

// endBatch ends the samples ps, which were read. Caller must not hold s.Mu.
func (s *MonitoredItemService) endBatch(ps []itemSample) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	// No value was read later: the next sample is an interval after each.
	at := time.Now()
	for i := range ps {
		ps[i].readAt = at
		s.endRead(&ps[i])
	}
}
