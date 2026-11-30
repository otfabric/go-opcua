// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const acURI = "http://opcfoundation.org/UA/FX/AC/"

func ns0(id uint32) ref { return ref{uaURI, id} }
func ac(id uint32) ref  { return ref{acURI, id} }

// newModel is a model of types, which link has not seen; the id of a type is
// its position, from 1.
func newModel(types ...*dataType) *model {
	m := &model{types: map[ref]*dataType{}, byName: map[string]*dataType{}, order: types}
	for i, t := range types {
		t.ns, t.id = "ac", uint32(i+1)
		m.types[ac(t.id)], m.byName["ac:"+t.name] = t, t
	}
	return m
}

// testModel has a type of every kind: 1 an enumeration, 2 an OptionSet, 3 an
// abstract Structure, 4 its subtype, 5 a union, 6 a Structure with optional
// fields, 7 a Structure with a field of every kind.
func testModel(t *testing.T) *model {
	t.Helper()
	m := newModel(
		&dataType{name: "ColorEnum", kind: kEnum, base: ns0(29), doc: "10.1", values: []value{{"Red", 0}, {"DarkBlue", 5}}},
		&dataType{name: "FlagsOptionSet", kind: kOptionSet, base: ns0(5), values: []value{{"First", 0}, {"Ninth", 8}}},
		&dataType{name: "ShapeDataType", kind: kStruct, abstract: true, base: ns0(22), doc: "10.3", own: []*field{{name: "Id", dt: ns0(7)}}},
		&dataType{name: "CircleDataType", kind: kStruct, base: ac(3), binary: 104, own: []*field{{name: "Radius", dt: ns0(290)}}},
		&dataType{name: "ChoiceUnion", kind: kUnion, base: ns0(12756), binary: 105, own: []*field{
			{name: "Count", dt: ns0(7)}, {name: "Nodes", dt: ns0(17), array: true}, {name: "Shape", dt: ac(3), allowSub: true}, {name: "Other", dt: ns0(17)},
		}},
		&dataType{name: "OptionsDataType", kind: kStruct, base: ns0(22), binary: 106, own: []*field{
			{name: "Name", dt: ns0(12)}, {name: "Limit", dt: ns0(6), optional: true}, {name: "Color", dt: ac(1), optional: true},
			{name: "Raw", dt: ns0(15), optional: true}, {name: "Choice", dt: ac(5), optional: true}, {name: "Shapes", dt: ac(3), array: true, allowSub: true, optional: true},
			{name: "Circle", dt: ac(4), optional: true},
		}},
		&dataType{name: "AllDataType", kind: kStruct, base: ns0(22), binary: 107, own: []*field{
			{name: "Bool", dt: ns0(1)}, {name: "Byte", dt: ns0(3)}, {name: "U16", dt: ns0(5)}, {name: "I32", dt: ns0(6)}, {name: "U32", dt: ns0(7)},
			{name: "F64", dt: ns0(290)}, {name: "Str", dt: ns0(12)}, {name: "Status", dt: ns0(19)}, {name: "Node", dt: ns0(17)},
			{name: "Address", dt: ns0(15502)}, {name: "Qos", dt: ns0(23604), array: true}, {name: "Strs", dt: ns0(12), array: true},
			{name: "Color", dt: ac(1)}, {name: "Colors", dt: ac(1), array: true}, {name: "Flags", dt: ac(2)}, {name: "Shape", dt: ac(3), allowSub: true},
			{name: "Circle", dt: ac(4)}, {name: "Circles", dt: ac(4), array: true}, {name: "AnyCircle", dt: ac(4), allowSub: true},
			{name: "Choice", dt: ac(5)},
		}},
	)
	require.NoError(t, m.link())
	return m
}

// emit is what f writes, formatted.
func emit(t *testing.T, m *model, f func(*emitter)) string {
	t.Helper()
	e := &emitter{m: m}
	e.p("package uafx\n")
	f(e)
	src, err := e.source()
	require.NoError(t, err, "%s", src)
	return strings.TrimPrefix(string(src), "package uafx\n\n")
}

// inFunc is what f writes in the body of a function, formatted.
func inFunc(t *testing.T, m *model, f func(*emitter)) string {
	t.Helper()
	s := emit(t, m, func(e *emitter) {
		e.p("func _() {")
		f(e)
		e.p("}")
	})
	s = strings.TrimSuffix(strings.TrimPrefix(s, "func _() {\n"), "}\n")
	return strings.ReplaceAll(strings.TrimSpace(s), "\n\t", "\n")
}

func TestEmitEnum(t *testing.T) {
	m := testModel(t)
	require.Equal(t, `// Color is the ColorEnum enumeration of Part 81 §10.1.
type Color int32

// The values of ColorEnum (Part 81 §10.1).
const (
	ColorRed      Color = 0
	ColorDarkBlue Color = 5
)

// String returns the name of the value, or its number if it has none.
func (v Color) String() string {
	switch v {
	case ColorRed:
		return "Red"
	case ColorDarkBlue:
		return "DarkBlue"
	}
	return "Color(" + strconv.FormatInt(int64(v), 10) + ")"
}
`, emit(t, m, func(e *emitter) { e.enum(m.order[0]) }))

	require.Equal(t, `// Flags is the FlagsOptionSet OptionSet of Part 81.
type Flags uint16

// The bits of FlagsOptionSet (Part 81).
const (
	FlagsFirst Flags = 1 << 0
	FlagsNinth Flags = 1 << 8
)

var flagsNames = []bitName{
	{0, "First"},
	{8, "Ninth"},
}

// String returns the names of the bits that are set, separated by "|",
// or "OK" when none is.
func (v Flags) String() string { return bitString(uint64(v), flagsNames) }
`, emit(t, m, func(e *emitter) { e.enum(m.order[1]) }))

	m.order[0].cfg = typeConfig{Doc: "Color is a color,\nof two.", Prefix: prefix("The"), NoString: true}
	require.Equal(t, `// Color is a color,
// of two.
type Color int32

// The values of ColorEnum (Part 81 §10.1).
const (
	TheRed      Color = 0
	TheDarkBlue Color = 5
)
`, emit(t, m, func(e *emitter) { e.enum(m.order[0]) }))
}

// tagged is the struct tag of an optional field whose name is that of the Go field.
const tagged = "`opcua:\",optional\"`"

func TestEmitTypes(t *testing.T) {
	m := testModel(t)
	src := emit(t, m, func(e *emitter) {
		e.iface(m.order[2])
		e.structType(m.order[3])
		e.structType(m.order[4])
		e.structType(m.order[5])
	})
	require.Equal(t, `// Shape is a value of the abstract ShapeDataType of Part 81 §10.3: *Circle.
type Shape interface {
	Structure
	isShape()
}

// Circle is the CircleDataType of Part 81.
type Circle struct {
	ID     uint32 `+"`opcua:\"Id\"`"+`
	Radius float64
}

func (*Circle) isShape() {}

// ChoiceUnion is the ChoiceUnion union of Part 81. At most one field is set; none is the
// null union.
type ChoiceUnion struct {
	Count *uint32
	Nodes []*ua.NodeID
	Shape Shape `+"`opcua:\",subtypes\"`"+`
	Other *ua.NodeID
}

// Options is the OptionsDataType of Part 81. A nil optional field is absent.
type Options struct {
	Name string
	// Limit is optional.
	Limit *int32 `+tagged+`
	// Color is optional.
	Color *Color `+tagged+`
	// Raw is optional.
	Raw []byte `+tagged+`
	// Choice is optional.
	Choice *ChoiceUnion `+tagged+`
	// Shapes is optional.
	Shapes []Shape `+"`opcua:\",optional,subtypes\"`"+`
	// Circle is optional.
	Circle *Circle `+tagged+`
}
`, src)

	m.order[3].cfg.Doc = "Circle is round."
	m.order[3].own[0].cfg.Doc = "Radius is half of\nthe diameter."
	require.Contains(t, emit(t, m, func(e *emitter) { e.structType(m.order[3]) }),
		"// Circle is round.\ntype Circle struct {\n\tID uint32 `opcua:\"Id\"`\n\t// Radius is half of\n\t// the diameter.\n\tRadius float64\n}")

	// The whole files: a type that is abstract is an interface.
	types := emit(t, m, func(e *emitter) { e.buf.Reset(); e.types() })
	require.True(t, strings.HasPrefix(types, header+"package uafx\n\nimport (\n"))
	require.Equal(t, 1, strings.Count(types, " interface {"))
	require.Equal(t, 4, strings.Count(types, " struct {"))
	require.Equal(t, header+`package uafx

import "github.com/otfabric/go-opcua/ua"

func init() {
	ua.RegisterEnumInfo(Color(0), ua.EnumInfo{Name: "ColorEnum", Values: []ua.EnumValue{
		{Name: "Red", Value: 0},
		{Name: "DarkBlue", Value: 5},
	}})
	ua.RegisterEnumInfo(Flags(0), ua.EnumInfo{Name: "FlagsOptionSet", OptionSet: true})
}
`, emit(t, m, func(e *emitter) { e.buf.Reset(); e.enumInfo() }))
}

// TestEmitGoType: the Go types of the fields, and which of them have a nil that
// stands for an absent one.
func TestEmitGoType(t *testing.T) {
	m := testModel(t)
	e := &emitter{m: m}
	f := func(of, i int) *field { return m.order[of].own[i] }
	for _, tc := range []struct {
		f             *field
		typ, nullable string
		eo, null      bool
	}{
		{f(6, 0), "bool", "*bool", false, false},
		{f(6, 7), "ua.StatusCode", "*ua.StatusCode", false, false},
		{f(6, 8), "*ua.NodeID", "*ua.NodeID", false, true},
		{f(6, 9), "*ua.ExtensionObject", "*ua.ExtensionObject", true, true},
		{f(6, 10), "[]*ua.ExtensionObject", "[]*ua.ExtensionObject", true, true},
		{f(6, 11), "[]string", "[]string", false, true},
		{f(6, 12), "Color", "*Color", false, false},
		{f(6, 14), "Flags", "*Flags", false, false},
		{f(6, 15), "Shape", "Shape", true, true},
		{f(6, 16), "*Circle", "*Circle", false, true},
		{f(6, 18), "*Circle", "*Circle", true, true},
		{f(5, 3), "[]byte", "[]byte", false, true},
	} {
		require.Equal(t, tc.typ, e.goType(tc.f, false), tc.f.name)
		require.Equal(t, tc.nullable, e.goType(tc.f, true), tc.f.name)
		require.Equal(t, tc.eo, e.isEO(tc.f), tc.f.name)
		require.Equal(t, tc.null, e.canBeNil(tc.f), tc.f.name)
	}
	// The only subtype of an abstract DataType is its Go type.
	shape := f(6, 15)
	typ, concrete := e.eoType(shape)
	require.Equal(t, "Shape", typ)
	require.False(t, concrete)
	shape.cfg.Concrete = "CircleDataType"
	typ, concrete = e.eoType(shape)
	require.Equal(t, "*Circle", typ)
	require.True(t, concrete)
	typ, concrete = e.eoType(f(6, 18))
	require.Equal(t, "*Circle", typ)
	require.True(t, concrete)
}

// TestEmitScalar: the encoding and decoding of one value of each kind.
func TestEmitScalar(t *testing.T) {
	m := testModel(t)
	owner := m.order[6]
	for name, want := range map[string][2]string{
		"Bool":   {"w.WriteBool(x)", "x = r.ReadBool()"},
		"Byte":   {"w.WriteUint8(x)", "x = r.ReadUint8()"},
		"U16":    {"w.WriteUint16(x)", "x = r.ReadUint16()"},
		"I32":    {"w.WriteInt32(x)", "x = r.ReadInt32()"},
		"U32":    {"w.WriteUint32(x)", "x = r.ReadUint32()"},
		"F64":    {"w.WriteFloat64(x)", "x = r.ReadFloat64()"},
		"Str":    {"w.WriteString(x)", "x = r.ReadString()"},
		"Status": {"w.WriteStruct(x)", "r.ReadStruct(&x)"},
		"Node":   {"w.WriteStruct(x)", "x = new(ua.NodeID)\nr.ReadStruct(x)"},
		"Address": {"w.WriteStruct(x)",
			"x = new(ua.ExtensionObject)\nr.ReadStruct(x)"},
		"Color": {"w.WriteInt32(int32(x))", "x = Color(r.ReadInt32())"},
		"Flags": {"w.WriteUint16(uint16(x))", "x = Flags(r.ReadUint16())"},
		"Shape": {"w.extensionObject(x)",
			"if s := r.extensionObject(func(s Structure) bool { _, ok := s.(Shape); return ok }); s != nil {\n\tx = s.(Shape)\n}"},
		"AnyCircle": {"w.extensionObject(x)",
			"if s := r.extensionObject(func(s Structure) bool { _, ok := s.(*Circle); return ok }); s != nil {\n\tx = s.(*Circle)\n}"},
		"Circle": {"if x == nil {\n\t(&Circle{}).encode(w)\n} else {\n\tx.encode(w)\n}", "x = new(Circle)\nx.decode(r)"},
		"Choice": {"if x == nil {\n\tw.WriteUint32(0)\n} else {\n\tx.encode(w)\n}",
			"{\n\tu := new(ChoiceUnion)\n\tu.decode(r)\n\tif !u.isNull() {\n\t\tx = u\n\t}\n}"},
		"Strs": {"w.WriteStruct(x)", "r.ReadStruct(&x)"},
		"Qos":  {"w.WriteStruct(x)", "r.ReadStruct(&x)"},
		"Colors": {"if w.length(len(x), x == nil) {\n\tfor _, x := range x {\n\t\tw.WriteInt32(int32(x))\n\t}\n}",
			"if n, ok := r.length(); ok {\n\tx = make([]Color, n)\n\tfor i := range x {\n\t\tx[i] = Color(r.ReadInt32())\n\t\tif r.Error() != nil {\n\t\t\treturn\n\t\t}\n\t}\n}"},
		"Circles": {"if w.length(len(x), x == nil) {\n\tfor _, x := range x {\n\t\tif x == nil {\n\t\t\t(&Circle{}).encode(w)\n\t\t} else {\n\t\t\tx.encode(w)\n\t\t}\n\t}\n}",
			"if n, ok := r.length(); ok {\n\tx = make([]*Circle, n)\n\tfor i := range x {\n\t\tx[i] = new(Circle)\n\t\tx[i].decode(r)\n\t\tif r.Error() != nil {\n\t\t\treturn\n\t\t}\n\t}\n}"},
	} {
		var f *field
		for _, x := range owner.own {
			if x.name == name {
				f = x
			}
		}
		require.NotNil(t, f, name)
		require.Equal(t, want[0], inFunc(t, m, func(e *emitter) { e.encodeValue(f, "x", false) }), name)
		require.Equal(t, want[1], inFunc(t, m, func(e *emitter) { e.decodeValue(owner, f, "x", false, false) }), name)
	}
}

// TestEmitPresent: a present optional field stays non-nil (see decodeValue).
func TestEmitPresent(t *testing.T) {
	m := testModel(t)
	owner := m.order[5]
	present := func(i int, alloc bool) string {
		return inFunc(t, m, func(e *emitter) { e.decodeValue(owner, owner.own[i], "v.X", alloc, true) })
	}
	require.Equal(t, "v.X = new(int32)\n*v.X = r.ReadInt32()", present(1, true))
	require.Equal(t, "v.X = new(Color)\n*v.X = Color(r.ReadInt32())", present(2, true))
	require.Equal(t, "v.X = new(ChoiceUnion)\nv.X.decode(r)", present(4, false))
	require.True(t, strings.HasSuffix(present(5, false), "\nif v.X == nil {\n\tv.X = []Shape{}\n}"))
	require.Equal(t, "r.ReadStruct(&v.X)\nif v.X == nil {\n\tv.X = []byte{}\n}", present(3, false))
	require.Equal(t, "w.WriteInt32(*v.X)", inFunc(t, m, func(e *emitter) { e.encodeValue(owner.own[1], "v.X", true) }))
	// A null ExtensionObject cannot be told from an absent one.
	u := m.order[4]
	require.True(t, strings.HasSuffix(inFunc(t, m, func(e *emitter) { e.decodeValue(u, u.own[2], "v.X", false, true) }),
		"\nif v.X == nil && r.Error() == nil {\n\tr.fail(\"ChoiceUnion.Shape: a null ExtensionObject\")\n}"))
}

// TestEmitCodec: the EncodingMask of a Structure with optional fields (Part 6
// §5.2.7) and the SwitchField of a union (§5.2.8).
func TestEmitCodec(t *testing.T) {
	m := testModel(t)
	opts := &dataType{ns: "ac", name: "PairDataType", kind: kStruct, goName: "Pair", optBits: 2, own: []*field{
		{name: "A", dt: ns0(7), optional: true}, {name: "B", dt: ns0(12)}, {name: "C", dt: ns0(17), optional: true},
	}}
	require.Equal(t, `func (v *Pair) encode(w *wbuf) {
	var mask uint32
	if v.A != nil {
		mask |= 1 << 0
	}
	if v.C != nil {
		mask |= 1 << 1
	}
	w.WriteUint32(mask)
	if v.A != nil {
		w.WriteUint32(*v.A)
	}
	w.WriteString(v.B)
	if v.C != nil {
		w.WriteStruct(v.C)
	}
}

func (v *Pair) decode(r *rbuf) {
	mask := r.ReadUint32()
	if mask>>2 != 0 {
		r.fail("PairDataType: reserved bits of the EncodingMask are set: %#x", mask)
	}
	if mask&(1<<0) != 0 {
		v.A = new(uint32)
		*v.A = r.ReadUint32()
	}
	v.B = r.ReadString()
	if mask&(1<<1) != 0 {
		v.C = new(ua.NodeID)
		r.ReadStruct(v.C)
	}
}
`, emit(t, m, func(e *emitter) { e.structCodec(opts) }))

	union := &dataType{ns: "ac", name: "PairUnion", kind: kUnion, goName: "PairUnion", own: []*field{{name: "A", dt: ns0(7)}, {name: "B", dt: ns0(17)}}}
	require.Equal(t, `func (v *PairUnion) encode(w *wbuf) {
	var sw uint32
	if v.A != nil {
		if sw != 0 {
			w.fail("PairUnion: more than one field is set")
			return
		}
		sw = 1
	}
	if v.B != nil {
		if sw != 0 {
			w.fail("PairUnion: more than one field is set")
			return
		}
		sw = 2
	}
	w.WriteUint32(sw)
	switch sw {
	case 1:
		w.WriteUint32(*v.A)
	case 2:
		w.WriteStruct(v.B)
	}
}

func (v *PairUnion) decode(r *rbuf) {
	switch sw := r.ReadUint32(); sw {
	case 0:
	case 1:
		v.A = new(uint32)
		*v.A = r.ReadUint32()
	case 2:
		v.B = new(ua.NodeID)
		r.ReadStruct(v.B)
	default:
		if r.Error() == nil {
			r.fail("PairUnion: SwitchField %d", sw)
		}
	}
}

func (v *PairUnion) isNull() bool { return v.A == nil && v.B == nil }
`, emit(t, m, func(e *emitter) { e.unionCodec(union) }))

	// The fields of the supertype come first (§5.2.6), and an abstract type has
	// no codec.
	src := emit(t, m, func(e *emitter) { e.buf.Reset(); e.codec() })
	require.Contains(t, src, "func (v *Circle) encode(w *wbuf) {\n\tw.WriteUint32(v.ID)\n\tw.WriteFloat64(v.Radius)\n}")
	require.Contains(t, src, "{nsAC, fxacid.CircleDataTypeEncodingDefaultBinary}:")
	require.Contains(t, src, "func (*Circle) encodingID() encodingID {\n\treturn encodingID{nsAC, fxacid.CircleDataTypeEncodingDefaultBinary}\n}")
	require.NotContains(t, src, "ShapeDataTypeEncoding")
	require.Contains(t, src, "func (v *ChoiceUnion) isNull() bool {")
}

func TestEmitSchema(t *testing.T) {
	m := testModel(t)
	src := emit(t, m, func(e *emitter) { e.buf.Reset(); e.schema() })
	for _, want := range []string{
		`{ns: "ac", name: "ColorEnum", enum: true, optionSet: false, zero: Color(0), values: []schemaValue{`,
		`{"DarkBlue", int64(ColorDarkBlue)},`,
		`{ns: "ac", name: "FlagsOptionSet", enum: true, optionSet: true, zero: Flags(0), values: []schemaValue{`,
		`{ns: "ac", name: "ShapeDataType", union: false, abstract: true, binary: 0, encodingConst: 0, value: nil, fields: []schemaField{`,
		`{ns: "ac", name: "CircleDataType", union: false, abstract: false, binary: 104, encodingConst: fxacid.CircleDataTypeEncodingDefaultBinary, value: new(Circle), fields: []schemaField{` +
			"\n\t\t" + `{name: "Id", dataType: "UInt32", array: false, optional: false, eo: false},`,
		`{ns: "ac", name: "ChoiceUnion", union: true,`,
		`{name: "Shapes", dataType: "ShapeDataType", array: true, optional: true, eo: true},`,
	} {
		require.Contains(t, src, want)
	}
}

// TestLinkErrors: what the generator does not support is refused.
func TestLinkErrors(t *testing.T) {
	str := &field{name: "S", dt: ns0(12)}
	st := func(name string, own ...*field) *dataType {
		return &dataType{name: name, kind: kStruct, base: ns0(22), binary: 1, own: own}
	}
	cfg := func(t *dataType, fields map[string]fieldConfig) *dataType {
		t.cfg.Fields = fields
		return t
	}
	var many []*field
	for range 33 {
		many = append(many, &field{name: "F", dt: ns0(12), optional: true})
	}
	for want, types := range map[string][]*dataType{
		"ac:ThingEnum and ac:ThingDataType have the Go name Thing": {st("ThingDataType"), {name: "ThingEnum", kind: kEnum, base: ns0(29)}},
		"ac:T.A: the namespace 0 DataType i=99999 is not in":       {st("T", &field{name: "A", dt: ns0(99999)})},
		"ac:T.A: unknown DataType nsu=" + acURI + ";i=9":           {st("T", &field{name: "A", dt: ac(9)})},
		"ac:T has no Default Binary encoding":                      {{name: "T", kind: kStruct, base: ns0(22)}},
		"ac:T has 33 optional fields":                              {st("T", many...)},
		"ac:E: the supertype nsu=" + acURI + ";i=9 is not":         {{name: "E", kind: kEnum, base: ac(9)}},
		"ac:O: OptionSet of i=6 is not supported":                  {{name: "O", kind: kOptionSet, base: ns0(6)}},
		"ac:T: the supertype nsu=" + uaURI + ";i=23":               {{name: "T", kind: kStruct, base: ns0(23), binary: 1}},
		"ac:U: a union with the supertype":                         {{name: "U", kind: kUnion, base: ns0(22), binary: 1, own: []*field{str}}},
		"config names the field X of ac:T":                         {cfg(st("T", str), map[string]fieldConfig{"X": {}})},
		"ac:T.A: Nope is not a concrete subtype":                   {cfg(st("T", &field{name: "A", dt: ac(2)}), map[string]fieldConfig{"A": {Concrete: "Nope"}}), st("Base")},
		"ac:T.A: Other is not a concrete subtype":                  {cfg(st("T", &field{name: "A", dt: ac(2)}), map[string]fieldConfig{"A": {Concrete: "Other"}}), st("Base"), st("Other")},
		"ac:T contains itself":                                     {st("T", &field{name: "A", dt: ac(1), array: true})},
	} {
		require.ErrorContains(t, newModel(types...).link(), want)
	}
	// Through the subtype an ExtensionObject field can hold.
	sub := &dataType{name: "Sub", kind: kStruct, base: ac(1), binary: 1, own: []*field{{name: "A", dt: ac(1)}}}
	require.ErrorContains(t, newModel(&dataType{name: "Base", kind: kStruct, abstract: true, base: ns0(22)}, sub).link(), "contains itself")
}

func TestResolve(t *testing.T) {
	r := resolver{uris: []string{acURI}, aliases: map[string]string{"Thing": "ns=1;i=7", "String": "i=12"}}
	for s, want := range map[string]ref{"Thing": ac(7), "String": ns0(12), "i=1": ns0(1), "ns=1;i=2": ac(2)} {
		got, err := r.resolve(s)
		require.NoError(t, err, s)
		require.Equal(t, want, got, s)
	}
	for _, s := range []string{"", "Unknown", "s=x", "ns=1", "ns=2;i=1", "ns=0;i=1", "ns=x;i=1", "ns=1;s=x", "i=x", "i=4294967296"} {
		_, err := r.resolve(s)
		require.Error(t, err, s)
	}
	require.Equal(t, "Name", stripPrefix("1:Name"))
	require.Equal(t, "Name", stripPrefix("Name"))
}

// TestLoadErrors: a NodeSet the generator cannot read. The first file is the
// one that is wrong.
func TestLoadErrors(t *testing.T) {
	set := func(body string) string {
		return `<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd"><NamespaceUris><Uri>` + namespaces[0].uri + `</Uri></NamespaceUris>` + body + `</UANodeSet>`
	}
	dt := func(id, refs, def string) string {
		return `<UADataType NodeId="` + id + `" BrowseName="1:T"><References>` + refs + `</References>` + def + `</UADataType>`
	}
	const (
		structure = `<Reference ReferenceType="HasSubtype" IsForward="false">i=22</Reference>`
		enum      = `<Reference ReferenceType="HasSubtype" IsForward="false">i=29</Reference>`
		def       = `<Definition Name="1:T"/>`
	)
	field := func(attrs string) string {
		return `<Definition Name="1:T"><Field Name="F" ` + attrs + `/></Definition>`
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"not XML":          {"<", namespaces[0].file + ": "},
		"no namespace":     {`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd"/>`, "the first namespace is not"},
		"NodeId":           {set(dt("s=x", structure, def)), "1:T: unknown DataType or non-numeric"},
		"supertype":        {set(dt("ns=1;i=1", `<Reference ReferenceType="HasSubtype" IsForward="false">s=x</Reference>`, def)), "non-numeric NodeId"},
		"encoding":         {set(`<UAObject NodeId="ns=1;s=x" BrowseName="Default Binary"/>` + dt("ns=1;i=1", `<Reference ReferenceType="HasEncoding">ns=1;s=x</Reference>`, def)), "non-numeric NodeId"},
		"no Definition":    {set(dt("ns=1;i=1", structure, "")), "T has no Definition"},
		"no Value":         {set(dt("ns=1;i=1", enum, field(""))), "T.F has no Value"},
		"DataType":         {set(dt("ns=1;i=1", structure, field(`DataType="Nope"`))), "T.F: unknown DataType"},
		"ValueRank":        {set(dt("ns=1;i=1", structure, field(`ValueRank="2"`))), "T.F: ValueRank 2 is not supported"},
		"the next NodeSet": {set(dt("ns=1;i=1", structure, field(""))), namespaces[1].file},
	} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, namespaces[0].file), []byte(tc.doc), 0o600))
		_, err := load(dir)
		require.ErrorContains(t, err, tc.want, name)
	}

	// The config of a type no NodeSet has.
	dir := t.TempDir()
	for _, n := range namespaces {
		doc := `<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd"><NamespaceUris><Uri>` + n.uri + `</Uri></NamespaceUris></UANodeSet>`
		require.NoError(t, os.WriteFile(filepath.Join(dir, n.file), []byte(doc), 0o600))
	}
	_, err := load(dir)
	require.ErrorContains(t, err, "which no NodeSet defines")
}
