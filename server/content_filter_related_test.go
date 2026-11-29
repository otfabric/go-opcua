// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// relatedFixture has Objects of the types Outer and Inner, a subtype of it.
type relatedFixture struct {
	srv                     *Server
	ns                      *NodeNameSpace
	outer, inner, innermost *Node
}

func newRelatedFixture(t *testing.T) *relatedFixture {
	t.Helper()
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	f := &relatedFixture{srv: srv, ns: ns}
	newType := func(name string, super *Node) *Node {
		n := NewFolderNode(ua.NewStringNodeID(ns.ID(), name), name)
		n.SetNodeClass(ua.NodeClassObjectType)
		ns.AddNode(n)
		super.AddRef(n, id.HasSubtype, true)
		return n
	}
	base := srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType))
	f.outer = newType("Outer", base)
	f.inner = newType("Inner", base)
	f.innermost = newType("Innermost", f.inner)
	return f
}

func (f *relatedFixture) object(name string, typ *Node) *Node {
	n := NewFolderNode(ua.NewStringNodeID(f.ns.ID(), name), name)
	f.ns.AddNode(n)
	n.AddRef(typ, id.HasTypeDefinition, true)
	return n
}

func relatedTo(ops ...any) *ua.ContentFilterElement {
	var out []*ua.ExtensionObject
	for _, o := range ops {
		switch x := o.(type) {
		case *ua.ExtensionObject:
			out = append(out, x)
		case *Node:
			out = append(out, lit(ua.MustVariant(x.ID())))
		case int:
			out = append(out, lit(ua.MustVariant(ua.NewNumericNodeID(0, uint32(x)))))
		default:
			out = append(out, lit(ua.MustVariant(x)))
		}
	}
	return cfe(ua.FilterOperatorRelatedTo, out...)
}

func (f *relatedFixture) eval(n *Node, elements ...*ua.ContentFilterElement) tvl {
	return evalFilter(f.srv, n, &ua.ContentFilter{Elements: elements})
}

// TestRelatedTo_Operands: Part 4 §7.7.3, Table 119.
func TestRelatedTo_Operands(t *testing.T) {
	f := newRelatedFixture(t)
	o, i := f.object("o", f.outer), f.object("i", f.innermost)
	o.AddRef(i, id.HasComponent, true)
	one := uint32(1)

	require.Equal(t, tvlTrue, f.eval(o, relatedTo(f.outer, f.innermost, int(id.HasComponent), one, false, false)))
	// Operand[4]: the subtypes of operand[0] and operand[1].
	require.Equal(t, tvlFalse, f.eval(o, relatedTo(f.outer, f.inner, int(id.HasComponent), one, false, false)))
	require.Equal(t, tvlTrue, f.eval(o, relatedTo(f.outer, f.inner, int(id.HasComponent), one, true, false)))
	require.Equal(t, tvlTrue, f.eval(o, relatedTo(int(id.BaseObjectType), f.inner, int(id.HasComponent), one, "true", false)))
	// Operand[5]: the subtypes of operand[2].
	require.Equal(t, tvlFalse, f.eval(o, relatedTo(f.outer, f.innermost, int(id.Aggregates), one, false, false)))
	require.Equal(t, tvlTrue, f.eval(o, relatedTo(f.outer, f.innermost, int(id.Aggregates), one, false, "1")))
	// "if this operand does not resolve to a Boolean, then a value of FALSE".
	require.Equal(t, tvlFalse, f.eval(o, relatedTo(f.outer, f.inner, int(id.HasComponent), one, int32(1), lit(nil))))
	// The inverse direction is not followed.
	require.Equal(t, tvlFalse, f.eval(i, relatedTo(f.innermost, f.outer, int(id.HasComponent), one, false, false)))

	// NodeIds and ExpandedNodeIds of this server.
	expanded := func(uri string, server uint32) *ua.ExpandedNodeID {
		return ua.NewExpandedNodeID(f.innermost.ID(), uri, server)
	}
	for want, ops := range map[tvl][]any{
		tvlTrue: {expanded("", 0), expanded(f.ns.Name(), 0)},
		// "If this operand does not resolve to an appropriate value then the
		// result of this operation shall always be False".
		tvlFalse: {expanded("urn:unknown", 0), expanded("", 1), "Innermost", lit(nil), o, ua.NewNumericNodeID(0, id.HasComponent),
			ua.NewStringNodeID(f.ns.ID(), "gone")},
	} {
		for _, op := range ops {
			require.Equal(t, want, f.eval(o, relatedTo(f.outer, op, int(id.HasComponent), one, false, false)), "%v", op)
		}
	}
	require.Equal(t, tvlFalse, f.eval(o, relatedTo(o, f.innermost, int(id.HasComponent), one, false, false)))
	require.Equal(t, tvlFalse, f.eval(o, relatedTo(f.outer, f.innermost, int(id.BaseObjectType), one, false, false)), "no ReferenceType")

	// Six operands.
	_, ok := validateFilter(&ua.ContentFilter{Elements: []*ua.ContentFilterElement{relatedTo(f.outer, f.innermost, int(id.HasComponent))}})
	require.False(t, ok)

	// References that lead nowhere.
	o.addRemoteRef(&ua.ReferenceDescription{ReferenceTypeID: ua.NewNumericNodeID(0, id.HasProperty), IsForward: true,
		NodeID: ua.NewExpandedNodeID(i.ID(), "urn:other", 1)})
	gone := f.object("gone", f.innermost)
	o.AddRef(gone, id.HasProperty, true)
	require.Equal(t, ua.StatusGood, f.ns.DeleteNode(gone.ID()))
	require.Equal(t, tvlFalse, f.eval(o, relatedTo(f.outer, f.innermost, int(id.HasProperty), one, false, false)))
}

// TestRelatedTo_Elements: operands that are other RelatedTo elements.
func TestRelatedTo_Elements(t *testing.T) {
	f := newRelatedFixture(t)
	top, mid, leaf, other := f.object("top", f.outer), f.object("mid", f.inner), f.object("leaf", f.innermost), f.object("other", f.inner)
	top.AddRef(mid, id.HasComponent, true)
	top.AddRef(other, id.Organizes, true)
	mid.AddRef(leaf, id.HasComponent, true)
	one := uint32(1)

	// Outer with an Inner that has an Innermost.
	nested := func(ref uint32) []*ua.ContentFilterElement {
		return []*ua.ContentFilterElement{
			relatedTo(f.outer, elemOp(1), int(ref), one, false, false),
			relatedTo(f.inner, f.innermost, int(id.HasComponent), one, false, false),
		}
	}
	require.Equal(t, tvlTrue, f.eval(top, nested(id.HasComponent)...))
	require.Equal(t, tvlFalse, f.eval(top, nested(id.Organizes)...))
	// The element as operand[0]: those that have an Inner, by Organizes.
	require.Equal(t, tvlTrue, f.eval(top,
		relatedTo(elemOp(1), f.inner, int(id.Organizes), one, false, false),
		relatedTo(f.outer, f.inner, int(id.HasComponent), one, false, false)))
	// One that does not resolve, with too few operands or that is no RelatedTo.
	require.Equal(t, tvlFalse, f.eval(top,
		relatedTo(f.outer, elemOp(1), int(id.HasComponent), one, false, false),
		relatedTo(f.inner, lit(nil), int(id.HasComponent), one, false, false)))
	for _, el := range []*ua.ContentFilterElement{
		cfe(ua.FilterOperatorRelatedTo, lit(nil)), cfe(ua.FilterOperatorNot, lit(ua.MustVariant(false)))} {
		require.Equal(t, tvlFalse, f.eval(top, relatedTo(f.outer, elemOp(1), int(id.HasComponent), one, false, false), el))
	}
	require.Equal(t, tvlFalse, f.eval(top, relatedTo(f.outer, elemOp(0), int(id.HasComponent), one, false, false)), "itself")
}

// TestRelatedTo_Subtype: the types themselves, "by setting operand[2] to the
// HasSubtype ReferenceType and operand[3] to 0".
func TestRelatedTo_Subtype(t *testing.T) {
	f := newRelatedFixture(t)
	n := f.object("n", f.outer)
	sub := func(super, sub any) tvl {
		return f.eval(n, relatedTo(super, sub, int(id.HasSubtype), uint32(0), false, false))
	}
	require.Equal(t, tvlTrue, sub(f.inner, f.innermost))
	require.Equal(t, tvlTrue, sub(int(id.BaseObjectType), f.innermost))
	require.Equal(t, tvlFalse, sub(f.innermost, f.inner))
	require.Equal(t, tvlFalse, sub(f.outer, f.innermost))

	// A type that the user may not browse.
	ev := func(hidden *Node) tvl {
		f.srv.cfg.accessController = &viewSwitch{browse: map[string]bool{hidden.ID().String(): true}}
		return evalFilterFor(f.srv, n, &ua.ContentFilter{Elements: []*ua.ContentFilterElement{
			relatedTo(f.inner, f.innermost, int(id.HasSubtype), uint32(0), false, false)}},
			f.srv.queryScope(context.Background(), nil, nil))
	}
	require.Equal(t, tvlTrue, ev(f.outer))
	require.Equal(t, tvlFalse, ev(f.inner))
	require.Equal(t, tvlFalse, ev(f.innermost))
}

// TestRelatedTo_Symmetric: a Symmetric Reference is followed from both ends.
func TestRelatedTo_Symmetric(t *testing.T) {
	f := newRelatedFixture(t)
	sym := NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "IsPeerOf"), "IsPeerOf")
	sym.SetNodeClass(ua.NodeClassReferenceType)
	sym.setAttr(ua.AttributeIDSymmetric, DataValueFromValue(true))
	f.ns.AddNode(sym)
	o, i := f.object("o", f.outer), f.object("i", f.inner)
	require.True(t, o.addRef(i, sym.ID(), true))
	require.Equal(t, tvlTrue, f.eval(o, relatedTo(f.outer, f.inner, sym, uint32(1), false, false)))
	require.Equal(t, tvlTrue, f.eval(i, relatedTo(f.inner, f.outer, sym, uint32(1), false, false)))
}

// TestRelatedTo_Limit: the References looked at for a candidate are limited;
// the result is NULL then.
func TestRelatedTo_Limit(t *testing.T) {
	f := newRelatedFixture(t)
	a, b := f.object("a", f.outer), f.object("b", f.outer)
	a.AddRef(b, id.HasComponent, true)
	b.AddRef(a, id.HasComponent, true)
	require.Equal(t, tvlNull, f.eval(a, relatedTo(f.outer, f.inner, int(id.HasComponent), uint32(1<<31), false, false)))
	require.Equal(t, tvlFalse, f.eval(a, relatedTo(f.outer, f.inner, int(id.HasComponent), uint32(0), false, false)))
}

// TestRelatedTo_MapNamespace: the type of a Node of a NameSpace without Nodes is
// that of the Reference.
func TestRelatedTo_MapNamespace(t *testing.T) {
	p, top, _ := mapPathFixture(t)
	f := &ua.ContentFilter{Elements: []*ua.ContentFilterElement{relatedTo(int(id.FolderType), int(id.BaseDataVariableType),
		int(id.HasComponent), uint32(0), true, true)}}
	require.Equal(t, tvlTrue, evalFilter(p.srv, top, f))
}
