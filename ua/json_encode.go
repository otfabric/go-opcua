// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"time"
	"unicode/utf8"
)

// EncodeJSON encodes v in the OPC UA JSON DataEncoding (Part 6 §5.4).
//
// v is a value of a built-in type (bool, int32, string, time.Time, *NodeID,
// *Variant, *DataValue, *ExtensionObject, ...), a pointer to a generated or
// registered structure, an enumeration, or a slice of any of these.
//
// The default output is the Compact encoding of OPC UA 1.05.04, the form
// open62541 1.5 emits and accepts; see [WithJSONForm] for the other forms.
// The result is unrelated to what encoding/json produces for the same value
// through the MarshalJSON methods of this package, which is a display format.
func EncodeJSON(v interface{}, opts ...CodecOption) ([]byte, error) {
	e := &jsonEncoder{o: newCodecOptions(opts)}
	if v == nil {
		e.buf = append(e.buf, "null"...)
	} else if err := e.value(reflect.ValueOf(v)); err != nil {
		return nil, err
	}
	if e.o.indent == "" {
		return e.buf, nil
	}
	var out bytes.Buffer
	if err := json.Indent(&out, e.buf, "", e.o.indent); err != nil {
		return nil, codecError(StatusBadEncodingError, "json", "", "%v", err)
	}
	return out.Bytes(), nil
}

type jsonEncoder struct {
	buf   []byte
	o     *codecOptions
	depth int
}

func (e *jsonEncoder) legacy() bool {
	return e.o.form == JSONLegacyReversible || e.o.form == JSONLegacyNonReversible
}

// omitsDefaults reports whether NULL and default values of the fields of a
// JSON object are omitted: "The CompactEncoding omits all fields in Structure
// values with a value equal to the default value for the type" (Part 6 §5.4.1,
// §5.4.6 Table 45). "The ReversibleEncoding is largely the same as the
// CompactEncoding" (§H.1), and no difference of Annex H is about these fields.
func (e *jsonEncoder) omitsDefaults() bool {
	return e.o.form == JSONCompact || e.o.form == JSONLegacyReversible
}

// symbolic reports whether enumerations are written as "Name_Value" and
// status codes carry their symbol.
func (e *jsonEncoder) symbolic() bool {
	return e.o.form == JSONVerbose || e.o.form == JSONLegacyNonReversible
}

func (e *jsonEncoder) raw(s string)  { e.buf = append(e.buf, s...) }
func (e *jsonEncoder) null()         { e.buf = append(e.buf, "null"...) }
func (e *jsonEncoder) uint(n uint64) { e.buf = strconv.AppendUint(e.buf, n, 10) }
func (e *jsonEncoder) int(n int64)   { e.buf = strconv.AppendInt(e.buf, n, 10) }

const jsonHex = "0123456789abcdef"

func (e *jsonEncoder) str(s string) {
	b := append(e.buf, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' && c != 0x7f {
				i++
				continue
			}
			b = append(b, s[start:i]...)
			switch c {
			case '"', '\\':
				b = append(b, '\\', c)
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			default:
				b = append(b, '\\', 'u', '0', '0', jsonHex[c>>4], jsonHex[c&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// JSON text must be valid UTF-8.
			b = append(b, s[start:i]...)
			b = append(b, `�`...)
			i++
			start = i
			continue
		}
		i += size
	}
	b = append(b, s[start:]...)
	e.buf = append(b, '"')
}

// obj writes the members of a JSON object and keeps track of the commas.
type jsonObj struct {
	e     *jsonEncoder
	first bool
}

func (e *jsonEncoder) object() *jsonObj {
	e.buf = append(e.buf, '{')
	return &jsonObj{e: e, first: true}
}

func (o *jsonObj) key(k string) {
	if !o.first {
		o.e.buf = append(o.e.buf, ',')
	}
	o.first = false
	o.e.buf = append(o.e.buf, '"')
	o.e.buf = append(o.e.buf, k...)
	o.e.buf = append(o.e.buf, '"', ':')
}

func (o *jsonObj) end() { o.e.buf = append(o.e.buf, '}') }

func (e *jsonEncoder) enter() error {
	e.depth++
	if e.depth > e.o.maxDepth {
		return codecError(StatusBadEncodingLimitsExceeded, "json", "", "nesting exceeds %d levels", e.o.maxDepth)
	}
	return nil
}

func (e *jsonEncoder) leave() { e.depth-- }

// value writes v. It never omits anything: omission of default values is
// decided by the structure that holds the field.
func (e *jsonEncoder) value(v reflect.Value) error {
	k := kindOf(v.Type())
	switch k {
	case kindInvalid:
		if v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
			if v.IsNil() {
				e.null()
				return nil
			}
			return e.value(v.Elem())
		}
		return codecError(StatusBadEncodingError, "json", "", "unsupported type %s", v.Type())
	case kindEnum:
		return e.enum(v)
	case kindStructPtr:
		if v.IsNil() {
			e.null()
			return nil
		}
		return e.structure(v.Elem(), nil)
	case kindStruct:
		return e.structure(v, nil)
	case kindArray:
		if v.IsNil() {
			e.null()
			return nil
		}
		if err := e.enter(); err != nil {
			return err
		}
		defer e.leave()
		e.buf = append(e.buf, '[')
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				e.buf = append(e.buf, ',')
			}
			if err := e.element(v.Index(i)); err != nil {
				return err
			}
		}
		e.buf = append(e.buf, ']')
		return nil
	}
	return e.builtin(TypeID(k), v)
}

// element writes an element of a JSON array. One that is NULL is the JSON
// literal null (Part 6 §5.4.2.1, §5.4.5), a null ExtensionObject as well,
// which is an empty object elsewhere in the Verbose encoding.
func (e *jsonEncoder) element(v reflect.Value) error {
	if x, ok := v.Interface().(*ExtensionObject); ok && isNullExtensionObject(x) {
		e.null()
		return nil
	}
	return e.value(v)
}

func (e *jsonEncoder) enum(v reflect.Value) error {
	if v.Kind() == reflect.Int64 || v.Kind() == reflect.Uint64 {
		// Only an OptionSet gets here, which has no symbols: "Int64 and
		// UInt64 values shall be formatted as a decimal number encoded as a
		// JSON string" (Part 6 §5.4.2.3).
		if v.CanInt() {
			e.str(strconv.FormatInt(v.Int(), 10))
		} else {
			e.str(strconv.FormatUint(v.Uint(), 10))
		}
		return nil
	}
	var n int64
	if v.CanInt() {
		n = v.Int()
	} else {
		n = int64(v.Uint())
	}
	if e.symbolic() {
		ei := codecTypes.enumInfo(v.Type())
		if name, ok := ei.symbol(n); ok {
			e.str(name + "_" + strconv.FormatInt(n, 10))
			return nil
		}
		if ei != nil && !ei.optionSet {
			// "If the literal is not known to the encoder, the numeric
			// value is encoded as a JSON string" (Part 6 §5.4.4.2). A type
			// that is not registered may be an OptionSet, a number.
			e.str(strconv.FormatInt(n, 10))
			return nil
		}
	}
	e.int(n)
	return nil
}

func (e *jsonEncoder) float(f float64, bits int) {
	switch {
	case math.IsNaN(f):
		e.raw(`"NaN"`)
	case math.IsInf(f, 1):
		e.raw(`"Infinity"`)
	case math.IsInf(f, -1):
		e.raw(`"-Infinity"`)
	default:
		e.raw(formatFloat(f, bits))
	}
}

func (e *jsonEncoder) builtin(typ TypeID, v reflect.Value) error {
	switch typ {
	case TypeIDBoolean:
		e.buf = strconv.AppendBool(e.buf, v.Bool())
	case TypeIDSByte, TypeIDInt16, TypeIDInt32:
		e.int(v.Int())
	case TypeIDByte, TypeIDUint16, TypeIDUint32:
		e.uint(v.Uint())
	case TypeIDInt64:
		e.str(strconv.FormatInt(v.Int(), 10))
	case TypeIDUint64:
		e.str(strconv.FormatUint(v.Uint(), 10))
	case TypeIDFloat:
		e.float(v.Float(), 32)
	case TypeIDDouble:
		e.float(v.Float(), 64)
	case TypeIDString:
		e.str(v.String())
	case TypeIDDateTime:
		e.str(formatDateTime(v.Interface().(time.Time)))
	case TypeIDByteString:
		if v.IsNil() {
			e.null()
		} else {
			e.buf = append(e.buf, '"')
			e.buf = base64.StdEncoding.AppendEncode(e.buf, v.Bytes())
			e.buf = append(e.buf, '"')
		}
	case TypeIDXMLElement:
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				e.null()
				return nil
			}
			v = v.Elem()
		}
		e.str(v.String())
	case TypeIDStatusCode:
		e.statusCode(StatusCode(v.Uint()))
	default:
		v = builtinPtr(v)
		if v.IsNil() {
			switch typ {
			case TypeIDGUID:
				e.str(guidString(zeroGUID()))
			case TypeIDExtensionObject:
				e.nullExtensionObject()
			default:
				e.null()
			}
			return nil
		}
		if err := e.enter(); err != nil {
			return err
		}
		defer e.leave()
		switch x := v.Interface().(type) {
		case *GUID:
			e.str(guidString(x))
		case *NodeID:
			e.nodeID(x)
		case *ExpandedNodeID:
			e.expandedNodeID(x)
		case *QualifiedName:
			e.qualifiedName(x)
		case *LocalizedText:
			e.localizedText(x)
		case *ExtensionObject:
			return e.extensionObject(x)
		case *DataValue:
			return e.dataValue(x)
		case *Variant:
			return e.variant(x)
		case *DiagnosticInfo:
			return e.diagnosticInfo(x)
		}
	}
	return nil
}

// statusSymbol returns the name of a StatusCode in the specification. The
// info bits in the lower 16 bits are not part of the code that is looked up
// (Part 6 §5.4.2.12).
func statusSymbol(s StatusCode) (string, bool) {
	d, ok := StatusCodes[s&0xFFFF0000]
	return d.Symbol, ok && d.Symbol != ""
}

// statusCode writes a StatusCode: a number in the reversible form, in the
// others an object, whose members are omitted for Good (Part 6 §5.4.2.12
// Table 37, §H.4 Table H.3).
func (e *jsonEncoder) statusCode(s StatusCode) {
	if e.o.form == JSONLegacyReversible {
		e.uint(uint64(s))
		return
	}
	o := e.object()
	if s != StatusOK {
		o.key("Code")
		e.uint(uint64(s))
		if sym, ok := statusSymbol(s); ok && e.symbolic() {
			o.key("Symbol")
			e.str(sym)
		}
	}
	o.end()
}

// isLegacyGood reports whether v is a StatusCode Good, which the 1.04 forms
// encode only as "an element of a JSON array" (Part 6 §H.4).
func (e *jsonEncoder) isLegacyGood(v reflect.Value) bool {
	return e.legacy() && v.IsValid() && kindOf(v.Type()) == codecKind(TypeIDStatusCode) && v.IsZero()
}

// legacyNodeID writes the members of the 1.04 NodeId object.
func (e *jsonEncoder) legacyNodeID(o *jsonObj, n *NodeID, nsURI string) {
	if n == nil {
		n = NewTwoByteNodeID(0)
	}
	switch n.Type() {
	case NodeIDTypeString:
		o.key("IdType")
		e.raw("1")
		o.key("Id")
		e.str(string(n.bid))
	case NodeIDTypeGUID:
		o.key("IdType")
		e.raw("2")
		o.key("Id")
		g := n.gid
		if g == nil {
			g = zeroGUID()
		}
		e.str(guidString(g))
	case NodeIDTypeByteString:
		o.key("IdType")
		e.raw("3")
		o.key("Id")
		e.str(base64.StdEncoding.EncodeToString(n.bid))
	default:
		o.key("Id")
		e.uint(uint64(n.nid))
	}
	e.legacyNamespace(o, "Namespace", n.ns, nsURI)
}

// legacyNamespace writes a namespace index, or the namespace URI where the
// 1.04 encoding asks for it: always for an ExpandedNodeId that carries one,
// and in the non-reversible form for every index above 1.
func (e *jsonEncoder) legacyNamespace(o *jsonObj, key string, ns uint16, uri string) {
	if uri == "" && e.o.form == JSONLegacyNonReversible && ns > 1 {
		uri, _ = e.o.namespaceURI(ns)
	}
	switch {
	case uri != "":
		o.key(key)
		e.str(uri)
	case ns != 0:
		o.key(key)
		e.uint(uint64(ns))
	}
}

func (e *jsonEncoder) nodeID(n *NodeID) {
	if !e.legacy() {
		e.str(e.o.formatNodeID(n))
		return
	}
	o := e.object()
	e.legacyNodeID(o, n, "")
	o.end()
}

func (e *jsonEncoder) expandedNodeID(x *ExpandedNodeID) {
	if !e.legacy() {
		e.str(e.o.formatExpandedNodeID(x))
		return
	}
	o := e.object()
	e.legacyNodeID(o, x.NodeID, x.NamespaceURI)
	if x.ServerIndex != 0 {
		o.key("ServerUri")
		if e.o.form == JSONLegacyNonReversible && int64(x.ServerIndex) < int64(len(e.o.servers)) {
			e.str(e.o.servers[x.ServerIndex])
		} else {
			e.uint(uint64(x.ServerIndex))
		}
	}
	o.end()
}

func (e *jsonEncoder) qualifiedName(q *QualifiedName) {
	if !e.legacy() {
		e.str(e.o.formatQualifiedName(q))
		return
	}
	o := e.object()
	o.key("Name")
	e.str(q.Name)
	e.legacyNamespace(o, "Uri", q.NamespaceIndex, "")
	o.end()
}

func (e *jsonEncoder) localizedText(l *LocalizedText) {
	if e.o.form == JSONLegacyNonReversible {
		e.str(l.Text)
		return
	}
	o := e.object()
	if l.Locale != "" {
		o.key("Locale")
		e.str(l.Locale)
	}
	if l.Text != "" {
		o.key("Text")
		e.str(l.Text)
	}
	o.end()
}

// isNullExtensionObject reports whether x is the null ExtensionObject: no
// body, whatever the type.
func isNullExtensionObject(x *ExtensionObject) bool {
	if x == nil {
		return true
	}
	if _, _, opaque := x.opaqueBody(); opaque {
		return false
	}
	rv := reflect.ValueOf(x.Value)
	for rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	return !rv.IsValid()
}

// nullExtensionObject writes the null ExtensionObject: an empty JSON object
// in the Verbose encoding (Part 6 §5.4.2.16), null in the others (§5.4.2.1,
// §H.7).
func (e *jsonEncoder) nullExtensionObject() {
	if e.o.form == JSONVerbose {
		e.raw("{}")
		return
	}
	e.null()
}

func (e *jsonEncoder) extensionObject(x *ExtensionObject) error {
	if isNullExtensionObject(x) {
		// JSON has no object with a TypeId and no body: UaTypeId alone is
		// a structure with default values.
		e.nullExtensionObject()
		return nil
	}
	opaque, isXML, ok := x.opaqueBody()
	keyType, keyEnc, keyBody := "UaTypeId", "UaEncoding", "UaBody"
	if e.legacy() {
		keyType, keyEnc, keyBody = "TypeId", "Encoding", "Body"
	}
	typeID := func(o *jsonObj, id *ExpandedNodeID) {
		o.key(keyType)
		e.expandedNodeID(id)
	}
	wireID := x.TypeID
	if wireID == nil {
		wireID = new(ExpandedNodeID)
	}
	if !e.legacy() { // 1.04 identifies the body by its encoding node
		wireID = e.o.dataTypeOf(wireID)
	}

	// Bodies that are not JSON: an XML element or an opaque binary blob.
	if ok {
		o := e.object()
		typeID(o, wireID)
		o.encodedBody(keyEnc, keyBody, opaque, isXML)
		o.end()
		return nil
	}
	if body, ok := x.Value.(*DynamicStructure); ok {
		// A structure decoded with its DataTypeDefinition goes as a
		// binary body, "UaEncoding" 1 (OPC 10000-6 §5.4.2.16).
		b, err := body.Encode()
		if err != nil {
			return err
		}
		if !e.legacy() {
			wireID = &ExpandedNodeID{NodeID: body.Type.DataTypeID}
		}
		o := e.object()
		typeID(o, wireID)
		o.encodedBody(keyEnc, keyBody, b, false)
		o.end()
		return nil
	}

	rv := reflect.ValueOf(x.Value)
	for rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	var info *structInfo
	id := wireID
	if rv.Kind() == reflect.Struct && kindOf(rv.Type()) == kindStruct {
		info = codecTypes.structInfo(rv.Type())
		switch {
		case e.legacy() && info.jsonID != nil:
			id = info.expandedTypeID(info.jsonID) // 1.04 identifies the body by its encoding node
		case info.dataTypeID != nil:
			id = info.expandedTypeID(info.dataTypeID)
		}
	}

	if e.o.form == JSONLegacyNonReversible {
		return e.value(rv) // the body only
	}
	if info != nil && !e.legacy() {
		// 1.05: the structure is encoded in place, next to UaTypeId.
		return e.structure(rv, func(o *jsonObj) { typeID(o, id) })
	}
	o := e.object()
	typeID(o, id)
	o.key(keyBody)
	if err := e.value(rv); err != nil {
		return err
	}
	o.end()
	return nil
}

// encodedBody writes the encoding marker (1 = binary, 2 = XML) and the body
// of an ExtensionObject whose body is not a JSON structure.
func (o *jsonObj) encodedBody(encKey, bodyKey string, body []byte, isXML bool) {
	e := o.e
	// "A ByteString containing an UA Binary or UA XML encoded Structure" (Table
	// 40); the XML body of 1.04 is the text.
	marker, text := "1", ""
	if isXML {
		marker = "2"
	}
	if isXML && e.legacy() {
		text = string(body)
	} else {
		text = base64.StdEncoding.EncodeToString(body)
	}
	o.key(encKey)
	e.raw(marker)
	o.key(bodyKey)
	e.str(text)
}

// variantMembers writes the members of a Variant into an open object. The
// 1.05 DataValue shares them with its own members.
func (e *jsonEncoder) variantMembers(o *jsonObj, m *Variant) error {
	m = m.unwrapped()
	if m == nil || m.Type() == TypeIDNull {
		return nil
	}
	keyType, keyValue := "UaType", "Value"
	if e.legacy() {
		keyType, keyValue = "Type", "Body"
	}
	o.key(keyType)
	e.uint(uint64(m.Type()))
	if rv := reflect.ValueOf(m.value); !m.Has(VariantArrayValues) &&
		(e.omitsDefaults() && isNullScalar(rv) || e.isLegacyGood(rv)) {
		// "The field is not encoded if the value is a NULL for nullable
		// built-in types" (Part 6 §5.4.2.17, §H.1). The Verbose form writes
		// the JSON literal null (§5.4.2.1), the 1.04 forms no Good (§H.4).
		return nil
	}
	o.key(keyValue)
	if err := e.variantValue(m, false); err != nil {
		return err
	}
	if m.Has(VariantArrayDimensions) {
		o.key("Dimensions")
		e.buf = append(e.buf, '[')
		for i, d := range m.arrayDimensions {
			if i > 0 {
				e.buf = append(e.buf, ',')
			}
			e.int(int64(d))
		}
		e.buf = append(e.buf, ']')
	}
	return nil
}

// isNullScalar reports whether the value of a scalar Variant is the null
// value of its type.
func isNullScalar(v reflect.Value) bool {
	if !v.IsValid() {
		return true
	}
	switch x := v.Interface().(type) {
	case []byte:
		return x == nil
	case *ExtensionObject:
		return isDefaultValue(v)
	}
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// variantValue writes the value of a Variant: a scalar, a flat array, or -
// in the non-reversible form - nested arrays for a matrix.
func (e *jsonEncoder) variantValue(m *Variant, nested bool) error {
	rv := reflect.ValueOf(m.value)
	if !m.Has(VariantArrayValues) {
		if !rv.IsValid() {
			e.null()
			return nil
		}
		return e.value(rv)
	}
	if nested {
		return e.nestedArray(rv)
	}
	e.buf = append(e.buf, '[')
	if rv.IsValid() {
		for i, el := range flattenVariant(rv, nil) {
			if i > 0 {
				e.buf = append(e.buf, ',')
			}
			if err := e.element(el); err != nil {
				return err
			}
		}
	}
	e.buf = append(e.buf, ']')
	return nil
}

func (e *jsonEncoder) nestedArray(rv reflect.Value) error {
	if !rv.IsValid() {
		e.raw("[]")
		return nil
	}
	if rv.Kind() != reflect.Slice || rv.Type() == typeBytes {
		return e.value(rv)
	}
	if err := e.enter(); err != nil {
		return err
	}
	defer e.leave()
	e.buf = append(e.buf, '[')
	for i := 0; i < rv.Len(); i++ {
		if i > 0 {
			e.buf = append(e.buf, ',')
		}
		if err := e.nestedArray(rv.Index(i)); err != nil {
			return err
		}
	}
	e.buf = append(e.buf, ']')
	return nil
}

func (e *jsonEncoder) variant(m *Variant) error {
	m = m.unwrapped()
	if m == nil || m.Type() == TypeIDNull {
		e.null()
		return nil
	}
	if e.o.form == JSONLegacyNonReversible {
		return e.variantValue(m, true)
	}
	o := e.object()
	if err := e.variantMembers(o, m); err != nil {
		return err
	}
	o.end()
	return nil
}

// dataValue writes a DataValue. A member that holds its default value is
// not encoded, in none of the forms (Part 6 §5.4.2.18 Table 42), also if the
// mask has its bit.
func (e *jsonEncoder) dataValue(d *DataValue) error {
	o := e.object()
	if d.Has(DataValueValue) && !isNullVariant(d.Value) {
		if e.legacy() {
			o.key("Value")
			if err := e.variant(d.Value); err != nil {
				return err
			}
		} else if err := e.variantMembers(o, d.Value); err != nil {
			return err
		}
	}
	if d.Has(DataValueStatusCode) && d.Status != StatusOK {
		o.key("Status")
		e.statusCode(d.Status)
	}
	if d.Has(DataValueSourceTimestamp) && !isNullDateTime(d.SourceTimestamp) {
		o.key("SourceTimestamp")
		e.str(formatDateTime(d.SourceTimestamp))
	}
	if d.hasSourcePicoseconds() && d.SourcePicoseconds != 0 {
		o.key("SourcePicoseconds")
		e.uint(uint64(d.SourcePicoseconds))
	}
	if d.Has(DataValueServerTimestamp) && !isNullDateTime(d.ServerTimestamp) {
		o.key("ServerTimestamp")
		e.str(formatDateTime(d.ServerTimestamp))
	}
	if d.hasServerPicoseconds() && d.ServerPicoseconds != 0 {
		o.key("ServerPicoseconds")
		e.uint(uint64(d.ServerPicoseconds))
	}
	o.end()
	return nil
}

// isNullVariant reports whether m is the null Variant.
func isNullVariant(m *Variant) bool {
	m = m.unwrapped()
	return m == nil || m.Type() == TypeIDNull
}

// isDefaultDataValue reports whether no member of d holds a value other than
// its default (Part 6 §5.1.2 Table 1, §5.4.2.18).
func isDefaultDataValue(d *DataValue) bool {
	return (!d.Has(DataValueValue) || isNullVariant(d.Value)) &&
		(!d.Has(DataValueStatusCode) || d.Status == StatusOK) &&
		(!d.Has(DataValueSourceTimestamp) || isNullDateTime(d.SourceTimestamp)) &&
		(!d.Has(DataValueServerTimestamp) || isNullDateTime(d.ServerTimestamp))
}

// isDefaultDiagnosticInfo reports whether no member of d holds a value other
// than its default (Part 6 §5.1.2 Table 1, §5.4.2.13).
func isDefaultDiagnosticInfo(d *DiagnosticInfo) bool {
	for level := 0; d != nil; level++ {
		if level == DefaultCodecMaxDepth {
			return false // the encoder reports the nesting
		}
		if d.Has(DiagnosticInfoSymbolicID) && d.SymbolicID != -1 ||
			d.Has(DiagnosticInfoNamespaceURI) && d.NamespaceURI != -1 ||
			d.Has(DiagnosticInfoLocale) && d.Locale != -1 ||
			d.Has(DiagnosticInfoLocalizedText) && d.LocalizedText != -1 ||
			d.Has(DiagnosticInfoAdditionalInfo) && d.AdditionalInfo != "" ||
			d.Has(DiagnosticInfoInnerStatusCode) && d.InnerStatusCode != StatusOK {
			return false
		}
		if !d.Has(DiagnosticInfoInnerDiagnosticInfo) {
			return true
		}
		d = d.InnerDiagnosticInfo
	}
	return true
}

// diagnosticInfo writes a DiagnosticInfo. A member that holds its default
// value is not encoded, in none of the forms (Part 6 §5.4.2.13 Table 38),
// also if the mask has its bit.
func (e *jsonEncoder) diagnosticInfo(d *DiagnosticInfo) error {
	o := e.object()
	if d.Has(DiagnosticInfoSymbolicID) && d.SymbolicID != -1 {
		o.key("SymbolicId")
		e.int(int64(d.SymbolicID))
	}
	if d.Has(DiagnosticInfoNamespaceURI) && d.NamespaceURI != -1 {
		o.key("NamespaceUri")
		e.int(int64(d.NamespaceURI))
	}
	if d.Has(DiagnosticInfoLocale) && d.Locale != -1 {
		o.key("Locale")
		e.int(int64(d.Locale))
	}
	if d.Has(DiagnosticInfoLocalizedText) && d.LocalizedText != -1 {
		o.key("LocalizedText")
		e.int(int64(d.LocalizedText))
	}
	if d.Has(DiagnosticInfoAdditionalInfo) && d.AdditionalInfo != "" {
		o.key("AdditionalInfo")
		e.str(d.AdditionalInfo)
	}
	if d.Has(DiagnosticInfoInnerStatusCode) && d.InnerStatusCode != StatusOK {
		o.key("InnerStatusCode")
		e.statusCode(d.InnerStatusCode)
	}
	if d.Has(DiagnosticInfoInnerDiagnosticInfo) && !isDefaultDiagnosticInfo(d.InnerDiagnosticInfo) {
		o.key("InnerDiagnosticInfo")
		if err := e.enter(); err != nil {
			return err
		}
		err := e.diagnosticInfo(d.InnerDiagnosticInfo)
		e.leave()
		if err != nil {
			return err
		}
	}
	o.end()
	return nil
}

// structure writes a structure as a JSON object. head, if set, writes
// members that precede the fields (the UaTypeId of an ExtensionObject).
func (e *jsonEncoder) structure(v reflect.Value, head func(*jsonObj)) error {
	if err := e.enter(); err != nil {
		return err
	}
	defer e.leave()
	info := codecTypes.structInfo(v.Type())
	o := e.object()
	if head != nil {
		head(o)
	}
	if info.union {
		if err := e.union(o, info, v); err != nil {
			return err
		}
		o.end()
		return nil
	}
	mask := info.encodingMask(v)
	if info.optional != nil {
		if info.tooManyOptional() {
			return codecError(StatusBadEncodingError, "json", "", "%s has more than %d optional fields", info.name, maxOptionalFields)
		}
		if e.omitsDefaults() {
			// The Verbose form, which shows every present field, has no
			// EncodingMask (Part 6 §5.4.7 Table 46).
			o.key(encodingMaskName)
			e.uint(uint64(mask))
		}
	}
	for i, name := range info.fields {
		f := v.Field(i)
		if bit, ok := info.optional[i]; ok {
			// Table 47
			if mask&(1<<bit) == 0 || e.omitsDefaults() && !info.subtypes[i] && isDefaultPresent(f) {
				continue
			}
		} else if e.omitsDefaults() && info.isDefaultField(i, f) || e.isLegacyGood(f) {
			continue
		}
		o.key(name)
		if err := e.field(info, i, f); err != nil {
			return err
		}
	}
	o.end()
	return nil
}

// union writes the members of a union: the SwitchField, which is "only present
// in the CompactEncoding", and the field, or none for a NULL union (Part 6
// §5.4.8 Table 48).
func (e *jsonEncoder) union(o *jsonObj, info *structInfo, v reflect.Value) error {
	idx, ok := info.unionField(v)
	if !ok {
		return codecError(StatusBadEncodingError, "json", "", "the union %s has more than one field", info.name)
	}
	if idx < 0 {
		return nil
	}
	if e.omitsDefaults() {
		o.key(switchFieldName)
		e.int(int64(idx) + 1)
	}
	o.key(info.fields[idx])
	return e.field(info, idx, v.Field(idx))
}

// isDefaultValue reports whether v holds the default value of its type, which
// the compact and 1.04 reversible JSON and the XML encoding leave out of structures.
// An empty but non-nil array or ByteString is not the default (null) value.
func isDefaultValue(v reflect.Value) bool {
	k := kindOf(v.Type())
	switch k {
	case kindInvalid:
		return v.IsZero()
	case kindEnum:
		return v.IsZero()
	case kindStructPtr:
		return v.IsNil() || isDefaultValue(v.Elem())
	case kindStruct:
		return codecTypes.structInfo(v.Type()).isDefault(v)
	case kindArray:
		return v.IsNil()
	}
	switch TypeID(k) {
	case TypeIDDateTime:
		return isNullDateTime(v.Interface().(time.Time))
	case TypeIDByteString:
		return v.IsNil()
	case TypeIDXMLElement:
		if v.Kind() == reflect.Pointer {
			return v.IsNil() || v.Elem().Len() == 0
		}
		return v.Len() == 0
	case TypeIDFloat, TypeIDDouble:
		// -0 and NaN are not the default and must survive.
		return math.Float64bits(v.Float()) == 0
	default:
	}
	if v.Kind() != reflect.Pointer && v.Kind() != reflect.Struct {
		return v.IsZero()
	}
	v = builtinPtr(v)
	if v.IsNil() {
		return true
	}
	switch x := v.Interface().(type) {
	case *GUID:
		return isZeroGUID(x)
	case *NodeID:
		return isNullNodeID(x)
	case *ExpandedNodeID:
		return isNullExpandedNodeID(x)
	case *QualifiedName:
		return x.NamespaceIndex == 0 && x.Name == ""
	case *LocalizedText:
		return x.Locale == "" && x.Text == ""
	case *ExtensionObject:
		return isNullExtensionObject(x)
	case *DataValue:
		return isDefaultDataValue(x)
	case *Variant:
		return isNullVariant(x)
	case *DiagnosticInfo:
		return isDefaultDiagnosticInfo(x)
	}
	return false
}
