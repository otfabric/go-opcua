// SPDX-License-Identifier: MIT

package uadp

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/mdcache"
	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/internal/typereg"
	"github.com/otfabric/go-opcua/ua"
)

// ErrRawData is returned by CheckRawData for DataSetMetaData whose fields the
// RawData field encoding is not defined for.
var ErrRawData = errors.New("pubsub/uadp: RawData restriction")

// CheckRawData checks the DataSetMetaData of a DataSet against the restrictions
// of the RawData field encoding (Part 14 §7.2.4.5.11): String and ByteString
// fields have a MaxStringLength, arrays ArrayDimensions; DataTypes are
// concrete, the ValueRank is -1 or above 0, and NodeId, ExpandedNodeId,
// QualifiedName, LocalizedText, XmlElement, DiagnosticInfo and DataValue are
// not used, nor are recursive Structures. The fields of Structures have to
// meet them as well. Encode and Decode do not apply them: without a bound
// there is no padding.
func CheckRawData(md *ua.DataSetMetaDataType) error {
	if md == nil {
		return fmt.Errorf("%w: no DataSetMetaData", ErrRawData)
	}
	rt := newRawTypes(md, nil)
	for i := range md.Fields {
		rf, err := rt.field(i)
		if err != nil {
			return fmt.Errorf("%w: field %d: %w", ErrRawData, i, err)
		}
		if rf.why != nil {
			return fmt.Errorf("%w: field %d: %w", ErrRawData, i, rf.why)
		}
	}
	return nil
}

// rawTypes resolves the DataTypes of the fields of a DataSetMetaData, each once.
// It is safe for concurrent use.
type rawTypes struct {
	md *ua.DataSetMetaDataType

	mu       sync.Mutex
	resolved map[int]resolvedField
	types    map[string]*rawType // by DataType NodeId; nil while it is resolved
	// The descriptions of md by DataType NodeId: the Structures, and the
	// first Enumeration, OptionSet and simple DataType of each.
	indexed bool
	defs    map[string]*ua.StructureDefinition
	enums   map[string]*ua.EnumDescription
	options map[string]uint32
	simple  map[string]*ua.SimpleTypeDescription
	// ns maps the NamespaceIndexes of md to those here, by which the types
	// are registered; nil if they are the same.
	ns *nsindex.Map
	// nested is the number of Structures being resolved.
	nested int
}

func newRawTypes(md *ua.DataSetMetaDataType, ns *nsindex.Map) *rawTypes {
	return &rawTypes{md: md, ns: ns}
}

type resolvedField struct {
	f   *rawField
	err error
}

// RawDataTypes keeps what the DataTypes of the DataSetMetaData of RawData fields
// are resolved to, for DecodeOptions.RawDataTypes. It knows the DataSetMetaData
// by its address, and keeps it until [RawDataTypes.Forget] or until it makes room
// for others: those that are kept have a bounded number of fields, namespaces and
// DataTypes together. It is safe for concurrent use.
type RawDataTypes struct {
	types *mdcache.Cache[*typesOf]
}

type typesOf struct {
	namespaces []string
	generation uint64
	rt         *rawTypes
}

// NewRawDataTypes returns an empty RawDataTypes.
func NewRawDataTypes() *RawDataTypes {
	return &RawDataTypes{types: mdcache.New[*typesOf](mdcache.DefaultLimit)}
}

// Forget drops what is kept of a DataSetMetaData.
func (t *RawDataTypes) Forget(md *ua.DataSetMetaDataType) { t.types.Forget(md) }

// of returns the types of md for a receiver with the given namespaces and the
// Go types registered now.
func (t *RawDataTypes) of(md *ua.DataSetMetaDataType, namespaces []string) *rawTypes {
	if md == nil {
		return newRawTypes(nil, nil)
	}
	generation := typereg.Generation.Load()
	return t.types.Get(md,
		func(x *typesOf) bool { return x.generation == generation && slices.Equal(x.namespaces, namespaces) },
		func() *typesOf {
			return &typesOf{namespaces: slices.Clone(namespaces), generation: generation, rt: newRawTypes(md, receivedNamespaces(md, namespaces))}
		}).rt
}

// rawType is the DataType of a field or of the elements of an array.
type rawType struct {
	id ua.TypeID
	// A Structure (ExtensionObject) is described by fields, or only by the
	// Go type registered for it, or not at all.
	def      ua.StructureType
	fields   []*rawField
	optional int // the number of optional fields
	goType   reflect.Type
	encoding *ua.NodeID
	// typeID is the TypeId of goType, with the URI of its namespace, if
	// encoding and those of the fields are mapped.
	typeID *ua.ExpandedNodeID
	// size is the size of a value with its padding, at most maxRawSize+1;
	// -1 if it is not fixed.
	size int64
	// why tells why RawData is not defined for the type.
	why error
}

// rawField is a field of a DataSet or a Structure.
type rawField struct {
	typ      *rawType // nil: typed by the value (encode without DataSetMetaData)
	dims     int      // 0 for a scalar
	maxDims  []uint32 // upper bounds of the dimensions, 0 = unbounded; nil or len dims
	maxLen   uint32   // MaxStringLength of String and ByteString
	exact    bool     // a ByteString that is always maxLen long
	optional bool
	size     int64
	why      error
}

// described tells whether the fields of a Structure are known.
func (t *rawType) described() bool { return t.fields != nil }

// encodingID returns the TypeId of the ExtensionObject of a Structure.
func (t *rawType) encodingID() *ua.ExpandedNodeID {
	if t.typeID != nil {
		return t.typeID
	}
	if t.goType != nil {
		return ua.ExtensionObjectTypeID(reflect.New(t.goType).Interface())
	}
	if t.encoding == nil {
		return nil
	}
	return &ua.ExpandedNodeID{NodeID: t.encoding}
}

// prefix returns the bytes in front of the elements of an array.
func (rf *rawField) prefix() int64 {
	if rf.dims == 1 {
		return 4
	}
	return 4 + 4*int64(rf.dims)
}

// elemSize returns the size of an element with its padding, -1 if it is not
// fixed.
func (rf *rawField) elemSize() int64 {
	switch rf.typ.id {
	case ua.TypeIDString, ua.TypeIDByteString:
		if rf.maxLen == 0 {
			return -1
		}
		return min(4+int64(rf.maxLen), maxRawSize+1)
	default:
		return rf.typ.size
	}
}

// fixedSize returns the size of the field with its padding, -1 if it is not
// fixed.
func (rf *rawField) fixedSize() int64 {
	n := rf.elemSize()
	if rf.dims == 0 || n < 0 {
		return n
	}
	if rf.maxDims == nil {
		return -1
	}
	for _, d := range rf.maxDims {
		if d == 0 {
			return -1
		}
		// Both are below 2^32.
		n = min(n*int64(min(d, maxRawSize+1)), maxRawSize+1)
	}
	return min(n+rf.prefix(), maxRawSize+1)
}

// rawSizes are the sizes of the built-in types of a fixed size (Part 6
// §5.2.2).
var rawSizes = map[ua.TypeID]int64{
	ua.TypeIDBoolean: 1, ua.TypeIDSByte: 1, ua.TypeIDByte: 1, ua.TypeIDInt16: 2, ua.TypeIDUint16: 2,
	ua.TypeIDInt32: 4, ua.TypeIDUint32: 4, ua.TypeIDInt64: 8, ua.TypeIDUint64: 8, ua.TypeIDFloat: 4,
	ua.TypeIDDouble: 8, ua.TypeIDDateTime: 8, ua.TypeIDGUID: 16, ua.TypeIDStatusCode: 4,
}

// builtInRawType returns the type of a built-in type.
func builtInRawType(t ua.TypeID) *rawType {
	if n, ok := rawSizes[t]; ok {
		return &rawType{id: t, size: n}
	}
	rt := &rawType{id: t, size: -1}
	switch t {
	case ua.TypeIDString, ua.TypeIDByteString: // sized by the field
	default:
		// NodeId, ExpandedNodeId, QualifiedName, LocalizedText, XmlElement,
		// DiagnosticInfo and DataValue are excluded; a Variant and an
		// ExtensionObject are the abstract BaseDataType and Structure.
		rt.why = fmt.Errorf("built-in type %d", t)
	}
	return rt
}

// rawSimpleTypes are the concrete simple DataTypes of namespace 0 that are no
// built-in types (Part 5 §12.2): DataSetMetaData describes those of other
// namespaces.
var rawSimpleTypes = map[uint32]ua.TypeID{
	id.IntegerID: ua.TypeIDUint32, id.Counter: ua.TypeIDUint32, id.Duration: ua.TypeIDDouble,
	id.NumericRange: ua.TypeIDString, id.UtcTime: ua.TypeIDDateTime, id.LocaleID: ua.TypeIDString,
	id.BitFieldMaskDataType: ua.TypeIDUint64, id.Index: ua.TypeIDUint32, id.VersionTime: ua.TypeIDUint32,
	id.NormalizedString: ua.TypeIDString, id.DecimalString: ua.TypeIDString, id.DurationString: ua.TypeIDString,
	id.TimeString: ua.TypeIDString, id.DateString: ua.TypeIDString, id.URIString: ua.TypeIDString,
	id.SemanticVersionString: ua.TypeIDString, id.TrimmedString: ua.TypeIDString, id.Handle: ua.TypeIDUint32,
	id.AudioDataType: ua.TypeIDByteString, id.ImageBMP: ua.TypeIDByteString, id.ImageGIF: ua.TypeIDByteString,
	id.ImageJPG: ua.TypeIDByteString, id.ImagePNG: ua.TypeIDByteString, id.ContinuationPoint: ua.TypeIDByteString,
	id.ApplicationInstanceCertificate: ua.TypeIDByteString,
}

// ns0ID returns the numeric identifier of a NodeId of namespace 0, 0 for
// another NodeId.
func ns0ID(n *ua.NodeID) uint32 {
	if n == nil || n.Namespace() != 0 {
		return 0
	}
	return n.IntID()
}

// abstractType reports whether a DataType of namespace 0 is abstract.
func abstractType(dt *ua.NodeID) bool {
	switch ns0ID(dt) {
	case id.Structure, id.BaseDataType, id.Number, id.Integer, id.UInteger, id.Enumeration, id.Image, id.OptionSet, id.Union:
		return true
	}
	return false
}

// field returns field i of the DataSetMetaData.
func (rt *rawTypes) field(i int) (*rawField, error) {
	if rt.md == nil {
		return &rawField{size: -1}, nil
	}
	if i < 0 || i >= len(rt.md.Fields) || rt.md.Fields[i] == nil {
		return nil, malformed("RawData field %d is not in the DataSetMetaData", i)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	r, ok := rt.resolved[i]
	if !ok {
		r.f, r.err = rt.resolve(rt.md.Fields[i])
		if rt.resolved == nil {
			rt.resolved = map[int]resolvedField{}
		}
		rt.resolved[i] = r
	}
	return r.f, r.err
}

// resolve returns the field f of the DataSetMetaData. rt.mu is held, as for
// what it calls.
func (rt *rawTypes) resolve(f *ua.FieldMetaData) (*rawField, error) {
	builtIn := ua.TypeID(f.BuiltInType)
	if n := ns0ID(f.DataType); builtIn == ua.TypeIDNull && n <= uint32(ua.TypeIDDiagnosticInfo) {
		builtIn = ua.TypeID(n)
	}
	if builtIn == ua.TypeIDNull || builtIn > ua.TypeIDDiagnosticInfo {
		return nil, unsupported("RawData field %q of built-in type %d", f.Name, f.BuiltInType)
	}
	var typ *rawType
	if builtIn == ua.TypeIDExtensionObject {
		var err error
		if typ, err = rt.structure(f.DataType); err != nil {
			return nil, err
		}
	} else {
		typ = builtInRawType(builtIn)
	}
	rf, err := newRawField(f.Name, typ, f.ValueRank, f.ArrayDimensions, f.MaxStringLength)
	if err != nil {
		return nil, err
	}
	if abstractType(f.DataType) {
		rf.why = fmt.Errorf("field %q has the abstract DataType %v", f.Name, f.DataType)
	}
	return rf, nil
}

// newRawField returns a field of type typ.
func newRawField(name string, typ *rawType, rank int32, dims []uint32, maxLen uint32) (*rawField, error) {
	if typ.size == 0 {
		// Nothing on the wire would bound how many there are.
		return nil, unsupported("RawData field %q without content", name)
	}
	rf := &rawField{typ: typ}
	switch {
	case len(dims) > 0:
		if rank > 0 && int(rank) != len(dims) {
			return nil, malformed("RawData field %q: ValueRank %d with %d ArrayDimensions", name, rank, len(dims))
		}
		rf.dims = len(dims)
		rf.maxDims = dims
	case rank == -1:
	case rank > 0:
		rf.dims = int(rank)
	default:
		// Any, ScalarOrOneDimension, OneOrMoreDimensions: the reader
		// cannot know the shape.
		return nil, unsupported("RawData field %q with ValueRank %d", name, rank)
	}
	if rf.dims > maxRawDimensions {
		return nil, malformed("RawData field %q with %d dimensions", name, rf.dims)
	}
	if typ.id == ua.TypeIDString || typ.id == ua.TypeIDByteString {
		rf.maxLen = maxLen
	}
	rf.size = rf.fixedSize()
	switch {
	case typ.why != nil:
		rf.why = fmt.Errorf("field %q: %w", name, typ.why)
	case rank != -1 && rank < 1:
		rf.why = fmt.Errorf("field %q has ValueRank %d", name, rank)
	case rf.size < 0 && rf.elemSize() < 0:
		rf.why = fmt.Errorf("field %q has no MaxStringLength", name)
	case rf.size < 0:
		rf.why = fmt.Errorf("field %q has no ArrayDimensions", name)
	case rf.size > maxRawSize:
		rf.why = fmt.Errorf("field %q has more than %d bytes", name, maxRawSize)
	}
	return rf, nil
}

// structure returns the Structure DataType dt.
func (rt *rawTypes) structure(dt *ua.NodeID) (*rawType, error) {
	if dt == nil {
		return &rawType{id: ua.TypeIDExtensionObject, size: -1, why: errors.New("a structure without DataType")}, nil
	}
	key := dt.String()
	t, seen := rt.types[key]
	if seen {
		if t == nil {
			return nil, unsupported("RawData structure %v contains itself", dt)
		}
		return t, nil
	}
	if rt.types == nil {
		rt.types = map[string]*rawType{}
	}
	if rt.nested >= ua.MaxBinaryNestingDepth {
		return nil, malformed("RawData structures nested %d deep", rt.nested)
	}
	rt.types[key] = nil
	rt.nested++
	t, err := rt.newStructure(dt, key)
	rt.nested--
	if err != nil {
		delete(rt.types, key)
		return nil, err
	}
	rt.types[key] = t
	return t, nil
}

func (rt *rawTypes) newStructure(dt *ua.NodeID, key string) (*rawType, error) {
	t := &rawType{id: ua.TypeIDExtensionObject, size: -1}
	rt.index()
	if n := rt.options[key]; n > 0 {
		t.goType = reflect.TypeOf(ua.OptionSet{})
		bs := builtInRawType(ua.TypeIDByteString)
		f := &rawField{typ: bs, maxLen: n, exact: true}
		f.size = f.fixedSize()
		t.fields = []*rawField{f, f}
		t.size = 2 * f.size
		return t, nil
	}
	def := rt.defs[key]
	t.goType = rt.goType(dt, def)
	t.typeID = rt.typeID(t.goType)
	if def == nil || len(def.Fields) == 0 {
		if t.goType != nil {
			t.size = goSize(t.goType, 0)
		}
		if t.size < 0 {
			t.why = fmt.Errorf("structure %v has no StructureDefinition", dt)
		}
		return t, nil
	}
	t.def, t.encoding = def.StructureType, def.DefaultEncodingID
	if t.def > ua.StructureTypeUnion {
		return nil, unsupported("RawData structure %v with fields that allow subtypes", dt)
	}
	for _, sf := range def.Fields {
		f, err := rt.structureField(sf)
		if err != nil {
			return nil, fmt.Errorf("structure %v: %w", dt, err)
		}
		if f.optional = sf.IsOptional && t.def == ua.StructureTypeStructureWithOptionalFields; f.optional {
			t.optional++
		}
		if t.why == nil {
			t.why = f.why
		}
		t.fields = append(t.fields, f)
	}
	if t.optional > 32 {
		return nil, malformed("RawData structure %v with %d optional fields", dt, t.optional)
	}
	t.size = t.describedSize()
	return t, nil
}

// goType returns the Go type of the structure DataType dt.
func (rt *rawTypes) goType(dt *ua.NodeID, def *ua.StructureDefinition) reflect.Type {
	if rt.ns == nil {
		return structTypeOf(dt, def)
	}
	var enc *ua.NodeID
	if def != nil {
		enc = def.DefaultEncodingID
	}
	for _, n := range []*ua.NodeID{rt.ns.NodeID(dt), rt.ns.NodeID(enc)} {
		if n == nil {
			continue
		}
		if t := lookupStructType(n); t != nil {
			return t
		}
	}
	return nil
}

// typeID returns the TypeId of the values of a Go type in a message whose
// indexes are mapped, nil for the type of its DataSetMetaData.
func (rt *rawTypes) typeID(t reflect.Type) *ua.ExpandedNodeID {
	if rt.ns == nil || t == nil {
		return nil
	}
	return rt.ns.TypeID(ua.ExtensionObjectTypeID(reflect.New(t).Interface()))
}

// describedSize returns the size of a Structure by its fields, -1 if it is not
// fixed.
func (t *rawType) describedSize() int64 {
	var sum, longest int64
	for _, f := range t.fields {
		if f.size < 0 {
			return -1
		}
		sum = min(sum+f.size, maxRawSize+1)
		longest = max(longest, f.size)
	}
	switch t.def {
	case ua.StructureTypeUnion:
		sum = 4 + longest // the SwitchField
	case ua.StructureTypeStructureWithOptionalFields:
		sum += 4 // the EncodingMask
	default:
	}
	return min(sum, maxRawSize+1)
}

// structureField returns a field of a Structure, whose DataType says how it is
// encoded.
func (rt *rawTypes) structureField(sf *ua.StructureField) (*rawField, error) {
	if sf == nil || sf.DataType == nil {
		return nil, malformed("RawData structure field without DataType")
	}
	typ, err := rt.fieldType(sf.DataType)
	if err != nil {
		return nil, err
	}
	rf, err := newRawField(sf.Name, typ, sf.ValueRank, sf.ArrayDimensions, sf.MaxStringLength)
	if err != nil {
		return nil, err
	}
	if abstractType(sf.DataType) {
		rf.why = fmt.Errorf("field %q has the abstract DataType %v", sf.Name, sf.DataType)
	}
	return rf, nil
}

// fieldType returns the type of a Structure field of DataType dt.
func (rt *rawTypes) fieldType(dt *ua.NodeID) (*rawType, error) {
	if n := ns0ID(dt); n != 0 {
		switch t, ok := rawSimpleTypes[n]; {
		case n <= uint32(ua.TypeIDDiagnosticInfo):
			return builtInRawType(ua.TypeID(n)), nil
		case n == id.Number || n == id.Integer || n == id.UInteger:
			return builtInRawType(ua.TypeIDVariant), nil
		case n == id.Enumeration:
			return builtInRawType(ua.TypeIDInt32), nil
		case ok:
			return builtInRawType(t), nil
		}
	}
	rt.index()
	key := dt.String()
	if d := rt.enums[key]; d != nil {
		return describedType(dt, ua.TypeID(d.BuiltInType), ua.TypeIDInt32)
	}
	if d := rt.simple[key]; d != nil {
		return describedType(dt, ua.TypeID(d.BuiltInType), ua.TypeIDNull)
	}
	return rt.structure(dt)
}

// describedType returns the built-in type t of an Enumeration or a simple
// DataType, def if it is not given.
func describedType(dt *ua.NodeID, t, def ua.TypeID) (*rawType, error) {
	if t == ua.TypeIDNull {
		t = def
	}
	if t == ua.TypeIDNull || t > ua.TypeIDDiagnosticInfo || t == ua.TypeIDExtensionObject {
		return nil, unsupported("RawData field of DataType %v with built-in type %d", dt, t)
	}
	return builtInRawType(t), nil
}

// index builds the maps of the descriptions of the DataSetMetaData.
func (rt *rawTypes) index() {
	if rt.indexed {
		return
	}
	rt.indexed = true
	rt.defs = make(map[string]*ua.StructureDefinition, len(rt.md.StructureDataTypes))
	for _, d := range rt.md.StructureDataTypes {
		if d != nil && d.DataTypeID != nil && d.StructureDefinition != nil {
			rt.defs[d.DataTypeID.String()] = d.StructureDefinition
		}
	}
	rt.enums = make(map[string]*ua.EnumDescription, len(rt.md.EnumDataTypes))
	rt.options = map[string]uint32{}
	for _, d := range rt.md.EnumDataTypes {
		if d == nil || d.DataTypeID == nil {
			continue
		}
		key := d.DataTypeID.String()
		if ua.TypeID(d.BuiltInType) != ua.TypeIDExtensionObject {
			if rt.enums[key] == nil {
				rt.enums[key] = d
			}
		} else if n, ok := optionSetLength(d); ok && rt.options[key] == 0 {
			rt.options[key] = n
		}
	}
	rt.simple = make(map[string]*ua.SimpleTypeDescription, len(rt.md.SimpleDataTypes))
	for _, d := range rt.md.SimpleDataTypes {
		if d != nil && d.DataTypeID != nil && rt.simple[d.DataTypeID.String()] == nil {
			rt.simple[d.DataTypeID.String()] = d
		}
	}
}

// optionSetLength returns the length of the ByteStrings of a subtype of the
// OptionSet Structure: "The length of the two ByteStrings in the OptionSet
// Structure is defined by highest bit number in the OptionSet definition".
func optionSetLength(d *ua.EnumDescription) (uint32, bool) {
	if d.EnumDefinition == nil {
		return 0, false
	}
	highest := int64(-1)
	for _, f := range d.EnumDefinition.Fields {
		if f != nil {
			highest = max(highest, f.Value)
		}
	}
	if highest < 0 || highest >= 8*maxRawSize {
		return 0, false
	}
	return uint32(highest/8) + 1, true
}

var binaryEncoder = reflect.TypeFor[interface{ Encode() ([]byte, error) }]()

// goSize returns the size of the values of a Go type without variable parts,
// -1 for another one.
func goSize(t reflect.Type, depth int) int64 {
	switch {
	case t == reflect.TypeOf(time.Time{}):
		return 8
	case t == reflect.TypeOf(&ua.GUID{}):
		return 16
	case depth > ua.MaxBinaryNestingDepth:
		return -1
	case t.Implements(binaryEncoder), reflect.PointerTo(t).Implements(binaryEncoder):
		return -1
	}
	switch t.Kind() {
	case reflect.Bool:
		return 1
	case reflect.Int8, reflect.Uint8, reflect.Int16, reflect.Uint16, reflect.Int32, reflect.Uint32,
		reflect.Int64, reflect.Uint64, reflect.Float32, reflect.Float64:
		return int64(t.Bits() / 8)
	case reflect.Pointer:
		if t.Elem().Kind() == reflect.Struct {
			return goSize(t.Elem(), depth+1)
		}
	case reflect.Struct:
		var sum int64
		for i := range t.NumField() {
			n := goSize(t.Field(i).Type, depth+1)
			if n < 0 {
				return -1
			}
			sum += n
		}
		return sum
	default:
	}
	return -1
}
