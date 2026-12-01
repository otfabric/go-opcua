// SPDX-License-Identifier: MIT

package server

import (
	"maps"
	"strings"

	"github.com/otfabric/go-opcua/ua"
)

// The sizes of what an audit event of an operation that failed has of the
// request. They are limits of this library.
const (
	// maxAuditArguments is how many of the arguments of a Call it has.
	maxAuditArguments = 64
	// maxAuditArgumentBytes is the encoded size of an argument and, as text,
	// of the Message. A larger argument is null.
	maxAuditArgumentBytes = 4 << 10
	// maxAuditSourceBytes is the encoded size of the SourceNode: the identifier
	// of a String NodeId has at most 4096 characters (Part 3 §8.2.4).
	maxAuditSourceBytes = 16<<10 + 16
	// maxAuditFieldBytes is the encoded size of a field. A larger one is null.
	maxAuditFieldBytes = 64 << 10
)

// largeValue reports whether v has more than limit bytes on the wire.
func largeValue(v interface{ Encode() ([]byte, error) }, limit int) bool {
	b, err := v.Encode()
	return err != nil || len(b) > limit
}

// boundedArguments returns the first maxAuditArguments of args, with a null
// value for each that is large.
func boundedArguments(args []*ua.Variant) []*ua.Variant {
	out := make([]*ua.Variant, min(len(args), maxAuditArguments))
	for i := range out {
		if out[i] = args[i]; args[i] != nil && largeValue(args[i], maxAuditArgumentBytes) {
			out[i] = nullField
		}
	}
	return out
}

// boundedAudit returns ev, an audit event, without what is large in it if it
// is of an operation that failed: the requester need not have had the right
// to it.
func boundedAudit(ev *BaseEvent) *BaseEvent {
	if ok, _ := ev.Fields["Status"].Value().(bool); ok {
		return ev
	}
	e := *ev
	e.Fields = maps.Clone(ev.Fields)
	for name, v := range e.Fields {
		if args, ok := v.Value().([]*ua.Variant); ok && name == "InputArguments" {
			v = ua.MustVariant(boundedArguments(args))
			e.Fields[name] = v
		}
		if v != nil && largeValue(v, maxAuditFieldBytes) {
			e.Fields[name] = nullField
		}
	}
	if e.SourceNode != nil && largeValue(e.SourceNode, maxAuditSourceBytes) {
		e.SourceNode = nil
	}
	if m := e.Message; m != nil && len(m.Text) > maxAuditArgumentBytes {
		c := *m
		c.Text = strings.ToValidUTF8(m.Text[:maxAuditArgumentBytes], "")
		e.Message = &c
	}
	return &e
}
