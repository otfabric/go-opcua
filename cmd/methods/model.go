// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/otfabric/go-opcua/internal/goname"
	"github.com/otfabric/go-opcua/internal/nodeset"
)

// objectType is an ObjectType of a family with its Methods.
type objectType struct {
	name    string // BrowseName
	goName  string
	id      uint32
	methods []*method
}

type method struct {
	name      string // BrowseName without the namespace
	goName    string // type name + method name
	id        uint32
	clause    string
	mandatory bool
	in, out   []*arg
	// events are the EventTypes the Method generates when it is called: the
	// targets of its AlwaysGeneratesEvent references (Part 3 §7.16), in the
	// order of their declaration.
	events []*eventType
}

// eventType is an EventType of a NodeSet: its BrowseName without the
// namespace, and its NodeId.
type eventType struct {
	name string
	id   qid
}

// arg is a declared Argument with the Go form of its value.
type arg struct {
	name     string
	field    string // Go field name
	dataType uint32
	// dataTypeNS is the namespace URI of the DataType, "" for namespace 0.
	dataTypeNS string
	// dataTypeName is the BrowseName of the DataType.
	dataTypeName string
	valueRank    int32
	description  string
	kind         *kind
	// structure is the Go type of a structure DataType ("ua.TrustListDataType").
	structure string
}

// kind is how the generated code holds and checks a value of a built-in
// type (Part 6 §5.1.2).
type kind struct {
	typeID string // the ua.TypeID constant, "" for any
	goType string // the Go type of a scalar
	// get is the generic helper that returns a scalar: scalar, pointer or
	// variant (uamethod/method.go).
	get string
	// pack wraps the field into a Variant, %s is the field.
	pack string
	// array is the Go type of the elements of a one-dimensional array, ""
	// if not supported.
	array string
	// arrayType is the Go type of the array when it is not a slice of
	// array.
	arrayType string
	// packArray wraps a field of the array type into a Variant; ""
	// is ua.MustVariant(%s).
	packArray string
}

// builtinTypes are the built-in types of Part 6 §5.1.2 by the NodeId of
// their DataType. A DataType that is a subtype of one is encoded as it
// (Part 3 §8: UtcTime is a DateTime). A built-in type that is not here, or
// whose array is "", fails the generator for an argument of it: add it when
// a family needs it.
var builtinTypes = map[uint32]*kind{
	1:  {typeID: "ua.TypeIDBoolean", goType: "bool", get: "scalar", pack: "ua.MustVariant(%s)", array: "bool"},
	2:  {typeID: "ua.TypeIDSByte", goType: "int8", get: "scalar", pack: "ua.MustVariant(%s)", array: "int8"},
	3:  {typeID: "ua.TypeIDByte", goType: "uint8", get: "scalar", pack: "ua.MustVariant(%s)", array: "uint8", arrayType: "ua.ByteArray"},
	4:  {typeID: "ua.TypeIDInt16", goType: "int16", get: "scalar", pack: "ua.MustVariant(%s)", array: "int16"},
	5:  {typeID: "ua.TypeIDUint16", goType: "uint16", get: "scalar", pack: "ua.MustVariant(%s)", array: "uint16"},
	6:  {typeID: "ua.TypeIDInt32", goType: "int32", get: "scalar", pack: "ua.MustVariant(%s)", array: "int32"},
	7:  {typeID: "ua.TypeIDUint32", goType: "uint32", get: "scalar", pack: "ua.MustVariant(%s)", array: "uint32"},
	8:  {typeID: "ua.TypeIDInt64", goType: "int64", get: "scalar", pack: "ua.MustVariant(%s)", array: "int64"},
	9:  {typeID: "ua.TypeIDUint64", goType: "uint64", get: "scalar", pack: "ua.MustVariant(%s)", array: "uint64"},
	10: {typeID: "ua.TypeIDFloat", goType: "float32", get: "scalar", pack: "ua.MustVariant(%s)", array: "float32"},
	11: {typeID: "ua.TypeIDDouble", goType: "float64", get: "scalar", pack: "ua.MustVariant(%s)", array: "float64"},
	12: {typeID: "ua.TypeIDString", goType: "string", get: "scalar", pack: "ua.MustVariant(%s)", array: "string"},
	13: {typeID: "ua.TypeIDDateTime", goType: "time.Time", get: "scalar", pack: "ua.MustVariant(%s)", array: "time.Time"},
	15: {typeID: "ua.TypeIDByteString", goType: "[]byte", get: "scalar", pack: "ua.MustVariant(%s)", array: "[]byte"},
	17: {typeID: "ua.TypeIDNodeID", goType: "*ua.NodeID", get: "pointer", pack: "ua.MustVariant(nodeID(%s))", array: "*ua.NodeID", packArray: "ua.MustVariant(nodeIDs(%s))"},
	19: {typeID: "ua.TypeIDStatusCode", goType: "ua.StatusCode", get: "scalar", pack: "ua.MustVariant(%s)", array: "ua.StatusCode"},
	21: {typeID: "ua.TypeIDLocalizedText", goType: "*ua.LocalizedText", get: "pointer", pack: "ua.MustVariant(localizedText(%s))", array: "*ua.LocalizedText"},
	24: {goType: "*ua.Variant", get: "variant", pack: "orNull(%s)"},
}

// The DataTypes of namespace 0 a DataType can derive from without being
// a subtype of a built-in type of builtinTypes.
const (
	dtStructure   = 22
	dtEnumeration = 29
)

// enumeration is how an enumeration DataType is encoded: an Int32 (Part 6
// §5.2.4).
var enumeration = builtinTypes[6]

// structure is how a structure DataType is encoded: an ExtensionObject
// (Part 6 §5.2.2.15) whose body is the structure.
var structure = &kind{typeID: "ua.TypeIDExtensionObject", get: "structure"}

// abstract is an abstract structure DataType: any ExtensionObject. A
// structure DataType outside namespace 0, which package ua has no Go type
// for, is one too: the ExtensionObject, whose encoding has the namespace
// index of the server.
var abstract = &kind{typeID: "ua.TypeIDExtensionObject", goType: "*ua.ExtensionObject", get: "pointer", pack: "ua.MustVariant(orNullObject(%s))", array: "*ua.ExtensionObject"}

// ns0NodeSet is the NodeSet of namespace 0, which the DataTypes of the
// NodeSet of another namespace derive from.
const ns0NodeSet = "internal/schema/Opc.Ua.NodeSet2.xml"

// model is the NodeSet of a family with the NodeSet of namespace 0 and
// those the family requires.
type model struct {
	set *nodeset.Set
	// ns0 is the NodeSet of namespace 0: set itself for a family of
	// namespace 0.
	ns0 *nodeset.Set
	// required are the NodeSets family.Requires names.
	required []*nodeset.Set
}

// load reads the NodeSet of a family, with that of namespace 0 for a
// family of another namespace and those it requires, and resolves its
// types.
func load(f family) ([]*objectType, error) {
	set, err := parse(f.NodeSet)
	if err != nil {
		return nil, err
	}
	m := model{set: set, ns0: set}
	if f.Namespace != "" {
		if m.ns0, err = parse(ns0NodeSet); err != nil {
			return nil, err
		}
	}
	for _, path := range f.Requires {
		r, err := parse(path)
		if err != nil {
			return nil, err
		}
		m.required = append(m.required, r)
	}
	return resolve(m, f)
}

// sets are the NodeSets parsed before, by path: the families share them.
var sets = map[string]*nodeset.Set{}

func parse(path string) (*nodeset.Set, error) {
	if set := sets[path]; set != nil {
		return set, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	set, err := nodeset.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	sets[path] = set
	return set, nil
}

// qid is a numeric NodeId by the URI of its namespace ("" for namespace
// 0), not by an index, which differs from NodeSet to NodeSet.
type qid struct {
	ns string
	id uint32
}

func (q qid) String() string {
	if q.ns == "" {
		return "i=" + strconv.FormatUint(uint64(q.id), 10)
	}
	return "nsu=" + q.ns + ";i=" + strconv.FormatUint(uint64(q.id), 10)
}

// qualify returns the qid of a numeric NodeId as set writes it.
func qualify(set *nodeset.Set, nodeID string) (qid, bool) {
	id := set.Resolve(nodeID)
	ns := ""
	if rest, ok := strings.CutPrefix(id, "ns="); ok {
		i := strings.IndexByte(rest, ';')
		if i < 0 {
			return qid{}, false
		}
		n, err := strconv.Atoi(rest[:i])
		if err != nil || n < 0 || n > len(set.NamespaceURIs) {
			return qid{}, false
		}
		if n > 0 {
			ns = set.NamespaceURIs[n-1]
		}
		id = rest[i+1:]
	}
	s, ok := strings.CutPrefix(id, "i=")
	if !ok {
		return qid{}, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return qid{ns, uint32(n)}, err == nil
}

// node returns the node of q and the NodeSet that has it, nil if no
// NodeSet of the model has it.
func (m model) node(q qid) (*nodeset.Node, *nodeset.Set) {
	if q.ns == "" {
		return m.ns0.Node(q.String()), m.ns0
	}
	for _, set := range append([]*nodeset.Set{m.set}, m.required...) {
		i := indexOf(set.NamespaceURIs, q.ns)
		if i < 0 {
			continue
		}
		if n := set.Node("ns=" + strconv.Itoa(i+1) + ";i=" + strconv.FormatUint(uint64(q.id), 10)); n != nil {
			return n, set
		}
	}
	return nil, nil
}

// objectTypeOf returns the ObjectType with the BrowseName name in namespace
// of set, the NodeSet of the file path.
func objectTypeOf(set *nodeset.Set, path, namespace, name string) (*nodeset.Node, error) {
	if namespace != "" {
		i := indexOf(set.NamespaceURIs, namespace)
		if i < 0 {
			return nil, fmt.Errorf("%s: no namespace %s", path, namespace)
		}
		name = strconv.Itoa(i+1) + ":" + name
	}
	for _, n := range set.OfClass(nodeset.ObjectType) {
		if n.BrowseName == name {
			return n, nil
		}
	}
	return nil, fmt.Errorf("%s: no ObjectType %s", path, name)
}

// resolve finds the ObjectTypes of a family in its NodeSet.
func resolve(m model, f family) ([]*objectType, error) {
	set := m.set
	var out []*objectType
	for _, name := range f.Types {
		n, err := objectTypeOf(set, f.NodeSet, f.Namespace, name)
		if err != nil {
			return nil, err
		}
		t := &objectType{name: name, goName: goname.Format(name)}
		if t.id, err = numericID(set, n.NodeID, f.Namespace); err != nil {
			return nil, err
		}
		for _, c := range set.Related(n, nodeset.HasComponent, true) {
			mn := set.Node(c)
			if mn == nil || mn.Class != nodeset.Method {
				continue
			}
			mt, err := resolveMethod(m, f, t, mn)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", name, mn.BrowseName, err)
			}
			t.methods = append(t.methods, mt)
		}
		if len(t.methods) == 0 {
			return nil, fmt.Errorf("%s: ObjectType %s has no Methods", f.NodeSet, name)
		}
		out = append(out, t)
	}
	return out, nil
}

func resolveMethod(mod model, f family, t *objectType, n *nodeset.Node) (*method, error) {
	set := mod.set
	name := localName(n.BrowseName)
	m := &method{
		name:      name,
		goName:    t.goName + goname.Format(name),
		clause:    clause(n.Documentation),
		mandatory: set.ModellingRule(n) == nodeset.ModellingRuleMandatory,
	}
	if c := f.Clauses[t.name+"."+name]; c != "" {
		m.clause = c
	}
	var err error
	if m.id, err = numericID(set, n.NodeID, f.Namespace); err != nil {
		return nil, err
	}
	in, out, err := set.MethodArguments(n)
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		src []nodeset.Argument
		dst *[]*arg
	}{{in, &m.in}, {out, &m.out}} {
		seen := map[string]bool{}
		for _, a := range x.src {
			r, err := resolveArg(mod, a)
			if err != nil {
				return nil, fmt.Errorf("argument %s: %w", a.Name, err)
			}
			if seen[r.field] {
				return nil, fmt.Errorf("argument %s: field %s twice", a.Name, r.field)
			}
			seen[r.field] = true
			*x.dst = append(*x.dst, r)
		}
	}
	if m.events, err = resolveEvents(mod, n); err != nil {
		return nil, err
	}
	return m, nil
}

// resolveEvents returns the EventTypes of the AlwaysGeneratesEvent
// references of the Method n: "The TargetNode of this ReferenceType shall
// be an ObjectType representing EventTypes" (Part 3 §7.16).
func resolveEvents(m model, n *nodeset.Node) ([]*eventType, error) {
	var out []*eventType
	for _, target := range m.set.Related(n, nodeset.AlwaysGeneratesEvent, true) {
		q, ok := qualify(m.set, target)
		if !ok {
			return nil, fmt.Errorf("AlwaysGeneratesEvent %s: not a numeric NodeId", target)
		}
		e, _ := m.node(q)
		if e == nil || e.Class != nodeset.ObjectType {
			return nil, fmt.Errorf("AlwaysGeneratesEvent %s: no ObjectType", q)
		}
		out = append(out, &eventType{name: localName(e.BrowseName), id: q})
	}
	return out, nil
}

// fieldInitialisms are the initialisms of argument names that
// goname.Format leaves alone (it is shared by the generators of exported
// identifiers that must not change): "IpAddresses" of
// CreateSelfSignedCertificate (OPC 10000-12 §7.10.6) is the field
// IPAddresses.
var fieldInitialisms = strings.NewReplacer("IpAddress", "IPAddress")

func resolveArg(m model, a nodeset.Argument) (*arg, error) {
	r := &arg{name: a.Name, field: fieldInitialisms.Replace(goname.Format(a.Name)), valueRank: a.ValueRank, description: a.Description.Text}
	if !goname.IsValidIdent(r.field) {
		return nil, fmt.Errorf("no Go name for %q", a.Name)
	}
	dt, ok := qualify(m.set, a.DataType)
	if !ok {
		return nil, fmt.Errorf("DataType %s is not a numeric NodeId", a.DataType)
	}
	r.dataType, r.dataTypeNS = dt.id, dt.ns
	r.dataTypeName = dt.String()
	if n, _ := m.node(dt); n != nil {
		r.dataTypeName = localName(n.BrowseName)
	}
	k, st, err := kindOf(m, dt)
	if err != nil {
		return nil, err
	}
	r.kind, r.structure = k, st
	switch a.ValueRank {
	case -1:
	case 1:
		if k.array == "" && k != structure {
			return nil, fmt.Errorf("arrays of DataType %s are not supported", dt)
		}
	default:
		// Any, ScalarOrOneDimension, OneOrMoreDimensions and more
		// dimensions: the Variant itself.
		r.kind = &kind{typeID: k.typeID, goType: "*ua.Variant", get: "variant", pack: "orNull(%s)"}
		r.structure = ""
	}
	return r, nil
}

// kindOf returns how a value of the DataType dt is held: its built-in
// type, or for a structure of namespace 0 the Go type of package ua. The
// supertypes of a DataType of another namespace lead to namespace 0 (Part
// 3 §8: a DataType is a subtype of a built-in type, of Enumeration or of
// Structure), through the NodeSets of the model.
func kindOf(m model, dt qid) (*kind, string, error) {
	seen := map[qid]bool{}
	for cur := dt; ; {
		if cur.ns == "" {
			if k := builtinTypes[cur.id]; k != nil {
				return k, "", nil
			}
			switch cur.id {
			case dtEnumeration:
				return enumeration, "", nil
			case dtStructure:
				n, _ := m.node(dt)
				if dt == cur || n == nil || n.IsAbstract || dt.ns != "" {
					return abstract, "", nil
				}
				return structure, "ua." + goname.Format(localName(n.BrowseName)), nil
			}
		}
		if seen[cur] {
			return nil, "", fmt.Errorf("DataType %s: the supertypes form a loop", dt)
		}
		seen[cur] = true
		n, set := m.node(cur)
		if n == nil {
			return nil, "", fmt.Errorf("DataType %s is not supported", cur)
		}
		sup, ok := qualify(set, set.SuperType(n))
		if !ok {
			return nil, "", fmt.Errorf("DataType %s is not supported", cur)
		}
		cur = sup
	}
}

// numericID returns the numeric identifier of a NodeId of the namespace of
// the family.
func numericID(set *nodeset.Set, nodeID, namespace string) (uint32, error) {
	id := set.Resolve(nodeID)
	want := 0
	if namespace != "" {
		want = indexOf(set.NamespaceURIs, namespace) + 1
	}
	ns := 0
	if rest, ok := strings.CutPrefix(id, "ns="); ok {
		i := strings.IndexByte(rest, ';')
		if i < 0 {
			return 0, fmt.Errorf("NodeId %s", nodeID)
		}
		n, err := strconv.Atoi(rest[:i])
		if err != nil {
			return 0, fmt.Errorf("NodeId %s", nodeID)
		}
		ns, id = n, rest[i+1:]
	}
	s, ok := strings.CutPrefix(id, "i=")
	if !ok || ns != want {
		return 0, fmt.Errorf("NodeId %s is not a numeric NodeId of the namespace", nodeID)
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("NodeId %s: %w", nodeID, err)
	}
	return uint32(n), nil
}

func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}

// localName returns a BrowseName without its namespace index.
func localName(bn string) string {
	if i := strings.IndexByte(bn, ':'); i > 0 {
		if _, err := strconv.ParseUint(bn[:i], 10, 16); err == nil {
			return bn[i+1:]
		}
	}
	return bn
}

// docURL matches the Documentation of a node of the NodeSets of the OPC
// Foundation: https://reference.opcfoundation.org/v105/Core/docs/Part20/4.2.2,
// or a page with the anchor of a subclause of it,
// https://reference.opcfoundation.org/v105/Core/docs/Part12/7.8.2/#7.8.2.3.
// The GDS NodeSet names the pages of OPC 10000-12 by its own path,
// https://reference.opcfoundation.org/GDS/docs/6.5.4, the DI NodeSet those
// of OPC 10000-100, https://reference.opcfoundation.org/DI/v105/docs/7.5, and
// the UAFX ones those of OPC 10000-81 by the version of the document,
// https://reference.opcfoundation.org/UAFX/Part81/v100/docs/6.4.3.
var docURL = regexp.MustCompile(`/(?:Part(\d+)(?:/v\d+/docs)?|(GDS|DI)(?:/v\d+)?/docs)/(\d+(?:\.\d+)*)/?(?:#(\d+(?:\.\d+)*))?$`)

// docParts are the Parts of the documents docURL names by a path.
var docParts = map[string]string{"GDS": "12", "DI": "100"}

// clause returns "OPC 10000-<part> §<clause>" for the Documentation URL of
// a node (the subclause of the anchor when there is one), "" when it names
// none.
func clause(doc string) string {
	m := docURL.FindStringSubmatch(strings.TrimSpace(doc))
	if m == nil {
		return ""
	}
	part := m[1]
	if m[2] != "" {
		part = docParts[m[2]]
	}
	if m[4] != "" {
		return "OPC 10000-" + part + " §" + m[4]
	}
	return "OPC 10000-" + part + " §" + m[3]
}
