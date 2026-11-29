// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/otfabric/go-opcua/internal/nodeset"
)

// chdirRoot runs the test from the module root, where the paths of the
// families are.
func chdirRoot(t *testing.T) {
	t.Helper()
	t.Chdir(filepath.Join("..", ".."))
}

// ns0Path is the NodeSet of namespace 0 from the directory of the
// package, where the tests start (chdirRoot changes it).
var ns0Path, _ = filepath.Abs(filepath.Join("..", "..", ns0NodeSet))

var ns0 = sync.OnceValues(func() (*nodeset.Set, error) {
	raw, err := os.ReadFile(ns0Path)
	if err != nil {
		return nil, err
	}
	return nodeset.Parse(raw)
})

// ns0Set is the NodeSet of namespace 0, parsed once: a parse takes seconds
// under the race detector.
func ns0Set(t *testing.T) *nodeset.Set {
	t.Helper()
	set, err := ns0()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// TestGenerated: the families emit the committed file (make check-gen holds
// that too), and the output is gofmt'ed Go.
func TestGenerated(t *testing.T) {
	chdirRoot(t)
	for _, f := range families {
		types, err := load(f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := emit(f, types)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(f.Out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s is not what the generator emits: run make gen", f.Out)
		}
		if _, err := format.Source(got); err != nil {
			t.Error(err)
		}
	}
}

// TestNextFamilies: the Methods of the UAFX AutomationComponentType and
// FunctionalEntityType have arguments of DataTypes of the FX Data model, a
// third NodeSet, without which they do not resolve: their family requires
// it (TestUAFXFamilies).
func TestNextFamilies(t *testing.T) {
	chdirRoot(t)
	for typ, want := range map[string]string{
		"AutomationComponentType": "DataType nsu=http://opcfoundation.org/UA/FX/Data/;i=1024 is not supported",
		"FunctionalEntityType":    "DataType nsu=http://opcfoundation.org/UA/FX/Data/;i=1028 is not supported",
	} {
		_, err := load(family{
			NodeSet:   "uafx/internal/model/opc.ua.fx.ac.nodeset2.xml",
			Namespace: "http://opcfoundation.org/UA/FX/AC/",
			Package:   "fxmethod",
			Out:       "unused",
			Types:     []string{typ},
		})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", typ, err, want)
		}
	}
}

// TestUAFXFamilies: the types of the UAFX AC NodeSet resolve with the UAFX
// Data NodeSet their family requires, those of the CM NodeSet with that of
// namespace 0: a Structure of the Data namespace is an ExtensionObject, an
// Enumeration an Int32, the FxCommandMask an UInt32 and an array of the
// ConnectionConfigurationSetOperation of the CM namespace a ByteArray. The
// clauses are those of the Documentation, or of the family.
func TestUAFXFamilies(t *testing.T) {
	chdirRoot(t)
	const data = "http://opcfoundation.org/UA/FX/Data/"
	ms := map[string]*method{}
	for _, f := range families {
		if f.Package != "fxmethod" {
			continue
		}
		types, err := load(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, typ := range types {
			for _, m := range typ.methods {
				ms[typ.name+"."+m.name] = m
			}
		}
		for name := range f.Clauses {
			if ms[name] == nil {
				t.Errorf("the clause of %s, which is no Method of the family", name)
			}
		}
	}
	if len(ms) != 13 {
		t.Errorf("%d Methods, want 13", len(ms))
	}
	est := ms["AutomationComponentType.EstablishConnections"]
	if est == nil || est.clause != "OPC 10000-81 §6.2.4.2" || !est.mandatory {
		t.Fatalf("EstablishConnections: %+v", est)
	}
	if a := est.in[0]; a.dataTypeNS != data || a.dataType != 1024 || a.goType() != "uint32" {
		t.Errorf("CommandMask: %+v", a)
	}
	if a := est.in[1]; a.dataTypeNS != data || a.kind != abstract || a.goType() != "[]*ua.ExtensionObject" || a.dataTypeName != "AssetVerificationDataType" {
		t.Errorf("AssetVerifications: %+v", a)
	}
	if a := ms["FunctionalEntityType.Verify"].out[0]; a.dataTypeNS != data || a.goType() != "int32" {
		t.Errorf("VerificationResult: %+v", a)
	}
	if a := ms["FxAssetType.VerifyAsset"].in[1]; a.dataTypeNS != "" || a.goType() != "[]*ua.KeyValuePair" {
		t.Errorf("ExpectedVerificationVariables: %+v", a)
	}
	cau := ms["ConnectionManagerConfigurationType.CloseAndUpdate"]
	if cau.clause != "OPC 10000-81 §F.3.3" {
		t.Errorf("CloseAndUpdate: %q", cau.clause)
	}
	if a := cau.in[2]; a.goType() != "ua.ByteArray" {
		t.Errorf("Operations: %+v", a)
	}
}

// TestByteArray: an array of Byte is a ua.ByteArray, which the getter of a
// namespace 0 contract takes whole, as the Variant has it.
func TestByteArray(t *testing.T) {
	ns0 := ns0Set(t)
	a, err := resolveArg(model{set: ns0, ns0: ns0}, nodeset.Argument{Name: "Operations", DataType: "i=3", ValueRank: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got := a.goType(); got != "ua.ByteArray" {
		t.Error(got)
	}
	if got := a.getter("m", true, 2); got != "scalar[ua.ByteArray](m, true, args, 2)" {
		t.Error(got)
	}
}

// gdsFamily is the family of the GDS Directory.
func gdsFamily(t *testing.T) family {
	t.Helper()
	for _, f := range families {
		if f.Package == "gdsmethod" {
			return f
		}
	}
	t.Fatal("no gdsmethod family")
	return family{}
}

// TestGDSFamilies: DirectoryType and CertificateDirectoryType of the GDS
// NodeSet resolve with the NodeSet of namespace 0: an
// ApplicationRecordDataType (OPC 10000-12 §6.5.5), a Structure of the GDS
// namespace, is an ExtensionObject with its DataType by the namespace URI;
// UtcTime is the DateTime it derives from, ApplicationDescription the Go
// type of package ua; the clauses are those of the Documentation of the GDS
// NodeSet (https://reference.opcfoundation.org/GDS/docs/6.5.4).
func TestGDSFamilies(t *testing.T) {
	chdirRoot(t)
	f := gdsFamily(t)
	types, err := load(f)
	if err != nil {
		t.Fatal(err)
	}
	ms := map[string]*method{}
	for _, typ := range types {
		for _, m := range typ.methods {
			ms[typ.name+"."+m.name] = m
		}
	}
	if len(ms) != 16 {
		t.Errorf("%d Methods, want 16", len(ms))
	}
	find := ms["DirectoryType.FindApplications"]
	if find == nil || find.clause != "OPC 10000-12 §6.5.4" || !find.mandatory || find.id != 15 {
		t.Fatalf("FindApplications: %+v", find)
	}
	rec := find.out[0]
	if rec.dataTypeNS != f.Namespace || rec.dataType != 1 || rec.kind != abstract || rec.goType() != "[]*ua.ExtensionObject" ||
		rec.dataTypeName != "ApplicationRecordDataType" || !strings.Contains(rec.doc(), "namespace index") {
		t.Errorf("Applications: %+v", rec)
	}
	query := ms["DirectoryType.QueryApplications"]
	if got := query.out[0]; got.dataType != 294 || got.dataTypeNS != "" || got.goType() != "time.Time" {
		t.Errorf("LastCounterResetTime: %+v", got)
	}
	if got := query.out[2]; got.structure != "ua.ApplicationDescription" || got.goType() != "[]*ua.ApplicationDescription" {
		t.Errorf("Applications: %+v", got)
	}
	revoke := ms["CertificateDirectoryType.RevokeCertificate"]
	if revoke.mandatory || revoke.clause != "OPC 10000-12 §7.9.6" {
		t.Errorf("RevokeCertificate: %+v", revoke)
	}
}

// TestDataTypesAcrossNodeSets: a DataType of the family's namespace
// derives from namespace 0, a DataType of a third namespace or a NodeId
// that is not numeric is not resolved.
func TestDataTypesAcrossNodeSets(t *testing.T) {
	chdirRoot(t)
	ns0 := ns0Set(t)
	gds, err := parse(gdsFamily(t).NodeSet)
	if err != nil {
		t.Fatal(err)
	}
	m := model{set: gds, ns0: ns0}
	uri := gds.NamespaceURIs[0]
	for _, c := range []struct {
		id   string
		want qid
		ok   bool
	}{
		{"i=12", qid{"", 12}, true},
		{"ns=0;i=12", qid{"", 12}, true},
		{"ns=1;i=1", qid{uri, 1}, true},
		{"String", qid{"", 12}, true}, // an alias
		{"ns=2;i=1", qid{}, false},
		{"ns=x;i=1", qid{}, false},
		{"ns=1", qid{}, false},
		{"ns=1;s=a", qid{}, false},
		{"i=x", qid{}, false},
	} {
		got, ok := qualify(gds, c.id)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("qualify(%q) = %v %v, want %v %v", c.id, got, ok, c.want, c.ok)
		}
	}
	if n, _ := m.node(qid{"urn:none", 1}); n != nil {
		t.Error("a node of a namespace of neither NodeSet")
	}
	if got := (qid{uri, 1}).String(); got != "nsu="+uri+";i=1" {
		t.Error(got)
	}
	k, st, err := kindOf(m, qid{uri, 1})
	if err != nil || k != abstract || st != "" {
		t.Errorf("ApplicationRecordDataType: %v %q %v", k, st, err)
	}
	if _, _, err := kindOf(m, qid{"urn:none", 1}); err == nil || !strings.Contains(err.Error(), "nsu=urn:none;i=1 is not supported") {
		t.Errorf("a DataType of a third namespace: %v", err)
	}
	// An argument whose DataType is not a numeric NodeId.
	if _, err := resolveArg(m, nodeset.Argument{Name: "A", DataType: "ns=1;s=x", ValueRank: -1}); err == nil || !strings.Contains(err.Error(), "not a numeric NodeId") {
		t.Errorf("a string NodeId: %v", err)
	}
	// An array of a DataType that is no structure and has no array type.
	if _, err := resolveArg(m, nodeset.Argument{Name: "A", DataType: "i=24", ValueRank: 1}); err == nil || !strings.Contains(err.Error(), "arrays of DataType i=24") {
		t.Errorf("an array of BaseDataType: %v", err)
	}
	// The node of a namespace two NodeSets name is the one that has it: the
	// AC NodeSet names the Data namespace, whose nodes the Data NodeSet has.
	ac, err := parse("uafx/internal/model/opc.ua.fx.ac.nodeset2.xml")
	if err != nil {
		t.Fatal(err)
	}
	data, err := parse("uafx/internal/model/opc.ua.fx.data.nodeset2.xml")
	if err != nil {
		t.Fatal(err)
	}
	q := qid{"http://opcfoundation.org/UA/FX/Data/", 1024}
	m = model{set: ac, ns0: ns0}
	if n, _ := m.node(q); n != nil {
		t.Error("the AC NodeSet has a node of the Data namespace")
	}
	m.required = []*nodeset.Set{data}
	if n, set := m.node(q); n == nil || set != data {
		t.Errorf("FxCommandMask: %v", n)
	}
}

// TestFamiliesOfPhase2: the push certificate management, SecurityGroup
// folder, key push target, PublishSubscribe, PubSub configuration model,
// alarm, LogObject and Lock Methods are families, and an argument name with an initialism goname leaves alone gets a Go field with
// it (IpAddresses of OPC 10000-12 §7.10.6).
func TestFamiliesOfPhase2(t *testing.T) {
	want := map[string]bool{
		"ServerConfigurationType": true, "SecurityGroupType": true, "SecurityGroupFolderType": true,
		"PubSubKeyPushTargetType": true, "PubSubKeyPushTargetFolderType": true, "PublishSubscribeType": true,
		"DataSetFolderType": true, "PubSubConnectionType": true, "WriterGroupType": true, "ReaderGroupType": true,
		"PubSubStatusType": true, "PubSubDiagnosticsType": true,
		"ConditionType": true, "DialogConditionType": true, "AcknowledgeableConditionType": true,
		"AlarmConditionType": true, "ShelvedStateMachineType": true, "AlarmMetricsType": true,
		"LogObjectType": true, "LockingServicesType": true,
		"KeyCredentialConfigurationFolderType": true, "KeyCredentialConfigurationType": true,
	}
	for _, f := range families {
		for _, typ := range f.Types {
			delete(want, typ)
		}
	}
	if len(want) > 0 {
		t.Errorf("not families: %v", want)
	}
	types, err := resolve(model{set: ns0Set(t), ns0: ns0Set(t)}, family{NodeSet: ns0NodeSet, Types: []string{"ServerConfigurationType"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range types[0].methods {
		if m.name != "CreateSelfSignedCertificate" {
			continue
		}
		if got := m.in[4]; got.name != "IpAddresses" || got.field != "IPAddresses" {
			t.Errorf("argument 4: %s as %s, want IpAddresses as IPAddresses", got.name, got.field)
		}
		return
	}
	t.Error("no CreateSelfSignedCertificate")
}

// eventsNodeSet is a NodeSet of urn:e whose MyType has a Method My with an
// AlwaysGeneratesEvent reference to target.
func eventsNodeSet(t *testing.T, target string) *nodeset.Set {
	t.Helper()
	set, err := nodeset.Parse([]byte(`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:e</Uri></NamespaceUris>
  <UAObjectType NodeId="ns=1;i=1" BrowseName="1:MyType"><References>
    <Reference ReferenceType="i=45" IsForward="false">i=58</Reference>
    <Reference ReferenceType="i=47">ns=1;i=2</Reference>
  </References></UAObjectType>
  <UAMethod NodeId="ns=1;i=2" BrowseName="1:My"><References>
    <Reference ReferenceType="i=47" IsForward="false">ns=1;i=1</Reference>
    <Reference ReferenceType="i=3065">i=2829</Reference>
    <Reference ReferenceType="i=3065">` + target + `</Reference>
  </References></UAMethod>
  <UAObjectType NodeId="ns=1;i=3" BrowseName="1:MyEventType"><References>
    <Reference ReferenceType="i=45" IsForward="false">i=2041</Reference>
  </References></UAObjectType>
</UANodeSet>`))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// TestEvents: a contract has the EventTypes of the AlwaysGeneratesEvent
// references of its Method (OPC 10000-3 §7.16), also those of its own
// namespace and in a package other than uamethod.
func TestEvents(t *testing.T) {
	f := family{NodeSet: "e.xml", Namespace: "urn:e", Package: "emethod", Out: "unused", Types: []string{"MyType"}}
	types, err := resolve(model{set: eventsNodeSet(t, "ns=1;i=3"), ns0: ns0Set(t)}, f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := emit(f, types)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Events: []uamethod.EventType{",
		`{Name: "AuditConditionCommentEventType", Namespace: "", ID: 2829}`,
		`{Name: "MyEventType", Namespace: "urn:e", ID: 3}`,
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("no %s in\n%s", want, got)
		}
	}
	for target, want := range map[string]string{
		"ns=1;s=a": "AlwaysGeneratesEvent ns=1;s=a: not a numeric NodeId",
		"ns=1;i=9": "AlwaysGeneratesEvent nsu=urn:e;i=9: no ObjectType",
		"i=2253":   "AlwaysGeneratesEvent i=2253: no ObjectType",
		"ns=1;i=2": "AlwaysGeneratesEvent nsu=urn:e;i=2: no ObjectType",
	} {
		_, err := resolve(model{set: eventsNodeSet(t, target), ns0: ns0Set(t)}, f)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", target, err, want)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	set := ns0Set(t)
	for _, f := range []family{
		{NodeSet: ns0NodeSet, Types: []string{"NoSuchType"}},
		{NodeSet: ns0NodeSet, Namespace: "urn:none", Types: []string{"FileType"}},
	} {
		if _, err := resolve(model{set: set, ns0: set}, f); err == nil {
			t.Errorf("%+v: no error", f)
		}
	}
	chdirRoot(t)
	if _, err := load(family{NodeSet: "internal/schema/none.xml", Types: []string{"FileType"}}); err == nil {
		t.Error("load of a missing NodeSet: no error")
	}
	if _, err := load(family{NodeSet: ns0NodeSet, Requires: []string{"internal/schema/none.xml"}, Types: []string{"FileType"}}); err == nil {
		t.Error("load with a missing required NodeSet: no error")
	}
	if err := run([]family{{NodeSet: "internal/schema/none.xml"}}, nil); err == nil {
		t.Error("run: no error")
	}
	if err := run(nil, []members{{Vars: []membersVar{{NodeSet: "internal/schema/none.xml"}}}}); err == nil {
		t.Error("run of members: no error")
	}
	ms := memberFiles[0]
	ms.Out = filepath.Join(t.TempDir(), "x.go")
	if err := run(nil, []members{ms}); err != nil {
		t.Error(err)
	}
	ms.Out = t.TempDir()
	if err := run(nil, []members{ms}); err == nil {
		t.Error("run of members to a directory: no error")
	}
}

// TestMembers: the members files are the committed ones, and a type without
// Transitions or mandatory children, or with a Transition that has not one
// FromState and one ToState, is an error.
func TestMembers(t *testing.T) {
	chdirRoot(t)
	for _, f := range memberFiles {
		got, err := emitMembers(f, parse)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(f.Out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s is not what the generator writes; run make gen", f.Out)
		}
	}
	doc := func(refs string) *nodeset.Set {
		set, err := nodeset.Parse([]byte(`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
<UAObjectType NodeId="i=1" BrowseName="T"><References><Reference ReferenceType="i=47">i=2</Reference><Reference ReferenceType="i=47">i=9</Reference></References></UAObjectType>
<UAObject NodeId="i=2" BrowseName="AToB"><References>` + refs + `</References></UAObject>
</UANodeSet>`))
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	const from, to = `<Reference ReferenceType="i=51">i=3</Reference>`, `<Reference ReferenceType="i=52">i=4</Reference>`
	for _, tc := range []struct {
		name, refs, typ string
		transitions     bool
		want            string
	}{
		{"a Transition", from + to, "T", true, "{3, 4}: 2, // AToB"},
		{"no ToState", from, "T", true, ""},
		{"no Transition", "", "T", true, ""},
		{"a Transition of another namespace", `<Reference ReferenceType="i=51">ns=1;i=3</Reference>` + to, "T", true, ""},
		{"a mandatory child", `<Reference ReferenceType="i=37">i=78</Reference>`, "T", false, `"AToB",`},
		{"no mandatory child", `<Reference ReferenceType="i=37">i=80</Reference>`, "T", false, ""},
		{"no type", "", "X", false, ""},
	} {
		got, err := emitMembers(members{Package: "p", Vars: []membersVar{{Type: tc.typ, Name: "v", Transitions: tc.transitions}}},
			func(string) (*nodeset.Set, error) { return doc(tc.refs), nil })
		if (err == nil) != (tc.want != "") || !strings.Contains(string(got), tc.want) {
			t.Errorf("%s: %s, %v", tc.name, got, err)
		}
	}
}

// TestNumbered: the States and Transitions of a state machine by number, and
// those that miss a number, a state or an effect.
func TestNumbered(t *testing.T) {
	const ns = "urn:test"
	doc := func(state, transition, refs, value, tnumber string) *nodeset.Set {
		set, err := nodeset.Parse([]byte(`<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd" xmlns:uax="http://opcfoundation.org/UA/2008/02/Types.xsd">
<NamespaceUris><Uri>` + ns + `</Uri></NamespaceUris>
<UAObjectType NodeId="ns=1;i=1" BrowseName="1:T"><References>
<Reference ReferenceType="i=47">` + state + `</Reference><Reference ReferenceType="i=47">` + transition + `</Reference><Reference ReferenceType="i=47">ns=1;i=9</Reference></References></UAObjectType>
<UAObjectType NodeId="ns=1;i=7" BrowseName="1:Empty"/>
<UAObject NodeId="` + state + `" BrowseName="1:A"><References><Reference ReferenceType="i=46">ns=1;i=4</Reference></References></UAObject>
<UAObject NodeId="` + transition + `" BrowseName="1:AToA"><References>` + refs + `</References></UAObject>
<UAVariable NodeId="ns=1;i=4" BrowseName="StateNumber"><Value><uax:UInt32>` + value + `</uax:UInt32></Value></UAVariable>
<UAVariable NodeId="ns=1;i=5" BrowseName="TransitionNumber"><Value><uax:UInt32>` + tnumber + `</uax:UInt32></Value></UAVariable>
</UANodeSet>`))
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	const (
		from   = `<Reference ReferenceType="i=51">ns=1;i=2</Reference>`
		to     = `<Reference ReferenceType="i=52">ns=1;i=2</Reference>`
		effect = `<Reference ReferenceType="i=54">ns=1;i=6</Reference>`
		number = `<Reference ReferenceType="i=46">ns=1;i=5</Reference>`
	)
	for _, tc := range []struct {
		name, refs, value, typ, want string
		transitions                  bool
		state, transition, tnumber   string
	}{
		{name: "states", value: "5", typ: "T", want: `5: {"A", 2},`},
		{name: "transitions", refs: from + to + effect + number, value: "5", typ: "T", transitions: true, want: `5: {"AToA", 5, 5, 3, 6},`},
		{name: "no states", value: "5", typ: "Empty"},
		{name: "no transitions", value: "5", typ: "T", transitions: true},
		{name: "a StateNumber that is none", value: "x", typ: "T"},
		{name: "no TransitionNumber", refs: from + to + effect, value: "5", typ: "T", transitions: true},
		{name: "no effect", refs: from + to + number, value: "5", typ: "T", transitions: true},
		{name: "a state without number", refs: from + `<Reference ReferenceType="i=52">ns=1;i=8</Reference>` + effect + number, value: "5", typ: "T", transitions: true},
		{name: "a state of another namespace", value: "5", typ: "T", state: "i=2"},
		{name: "a transition of another namespace", refs: from + to + effect + number, value: "5", typ: "T", transitions: true, transition: "i=3"},
		{name: "a TransitionNumber that is none", refs: from + to + effect + number, value: "5", typ: "T", transitions: true, tnumber: "x"},
		{name: "two FromStates", refs: from + `<Reference ReferenceType="i=51">ns=1;i=8</Reference>` + to + effect + number, value: "5", typ: "T", transitions: true},
		{name: "an effect of another namespace", refs: from + to + `<Reference ReferenceType="i=54">i=6</Reference>` + number, value: "5", typ: "T", transitions: true},
	} {
		got, err := emitMembers(members{Package: "p", Vars: []membersVar{{Namespace: ns, Type: tc.typ, Name: "v", Transitions: tc.transitions, Key: "K", Elem: "E"}}},
			func(string) (*nodeset.Set, error) {
				return doc(cmp.Or(tc.state, "ns=1;i=2"), cmp.Or(tc.transition, "ns=1;i=3"), tc.refs, tc.value, cmp.Or(tc.tnumber, tc.value)), nil
			})
		if (err == nil) != (tc.want != "") || !strings.Contains(string(got), tc.want) {
			t.Errorf("%s: %s, %v", tc.name, got, err)
		}
	}
}

func TestClause(t *testing.T) {
	for doc, want := range map[string]string{
		"https://reference.opcfoundation.org/v105/Core/docs/Part20/4.2.2":          "OPC 10000-20 §4.2.2",
		"https://reference.opcfoundation.org/v105/Core/docs/Part20/4.2.2/":         "OPC 10000-20 §4.2.2",
		"https://reference.opcfoundation.org/v105/Core/docs/Part12/7.8.2/#7.8.2.3": "OPC 10000-12 §7.8.2.3",
		"":                          "",
		"https://example.com/other": "",
		"https://reference.opcfoundation.org/GDS/docs/6.5.4":              "OPC 10000-12 §6.5.4",
		"https://reference.opcfoundation.org/GDS/v105/docs/7.9.11":        "OPC 10000-12 §7.9.11",
		"https://reference.opcfoundation.org/UAFX/Part81/v100/docs/6.4.3": "OPC 10000-81 §6.4.3",
		"https://reference.opcfoundation.org/DI/v105/docs/7.5":            "OPC 10000-100 §7.5",
		"https://reference.opcfoundation.org/ADI/v105/docs/7.5":           "",
	} {
		if got := clause(doc); got != want {
			t.Errorf("clause(%q) = %q, want %q", doc, got, want)
		}
	}
}
