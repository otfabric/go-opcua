// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"go/format"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/internal/goname"
	"github.com/otfabric/go-opcua/internal/nodeset"
)

// members is a file with what types of NodeSets declare of their members:
// the Transitions of state machines and the mandatory children.
type members struct {
	// Package and Out are the Go package and the file written, relative to
	// the module root.
	Package, Out string
	Vars         []membersVar
}

// membersVar is a variable of a members file.
type membersVar struct {
	// NodeSet, Namespace and Type are as those of a family.
	NodeSet, Namespace, Type string
	// Name is the variable.
	Name string
	// Transitions makes the variable a map from the states of a Transition,
	// {FromState, ToState}, to the Transition, all NodeIds of namespace 0
	// (OPC 10000-16 §4.4.11 to §4.4.13). Otherwise it has the
	// BrowseNames, without the namespace, of the children with the
	// ModellingRule Mandatory (OPC 10000-3 §6.4.4.4.1), sorted.
	Transitions bool
}

// memberFiles are the members files generated. The code that uses them has
// the behaviour: the conditions of a transition, the findings of an
// inspection.
var memberFiles = []members{
	{
		Package: "server",
		Out:     "server/statemachines_gen.go",
		Vars: []membersVar{
			{NodeSet: ns0NodeSet, Type: "ShelvedStateMachineType", Name: "shelvedTransitions", Transitions: true},
			{NodeSet: ns0NodeSet, Type: "ExclusiveLimitStateMachineType", Name: "exclusiveLimitTransitions", Transitions: true},
		},
	},
	{
		Package: "uafx",
		Out:     "uafx/mandatory_gen.go",
		Vars: []membersVar{
			{NodeSet: acNodeSet, Namespace: acNamespace, Type: "AutomationComponentType", Name: "mandatoryAC"},
			{NodeSet: acNodeSet, Namespace: acNamespace, Type: "ConnectionEndpointType", Name: "mandatoryEndpoint"},
			{NodeSet: acNodeSet, Namespace: acNamespace, Type: "PubSubConnectionEndpointType", Name: "mandatoryPubSubEndpoint"},
			{NodeSet: cmNodeSet, Namespace: cmNamespace, Type: "ConnectionManagerType", Name: "mandatoryCM"},
		},
	},
}

// The NodeSets of the UAFX AutomationComponent and ConnectionManager.
const (
	acNodeSet   = "uafx/internal/model/opc.ua.fx.ac.nodeset2.xml"
	acNamespace = "http://opcfoundation.org/UA/FX/AC/"
	cmNodeSet   = "uafx/internal/model/opc.ua.fx.cm.nodeset2.xml"
	cmNamespace = "http://opcfoundation.org/UA/FX/CM/"
)

// emitMembers returns the source of f.
func emitMembers(f members, parse func(path string) (*nodeset.Set, error)) ([]byte, error) {
	e := &emitter{}
	var sources []string
	body := &emitter{}
	for _, v := range f.Vars {
		set, err := parse(v.NodeSet)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(sources, v.NodeSet) {
			sources = append(sources, v.NodeSet)
		}
		n, err := objectTypeOf(set, v.NodeSet, v.Namespace, v.Type)
		if err != nil {
			return nil, err
		}
		if v.Transitions {
			err = body.transitions(set, n, v)
		} else {
			err = body.mandatory(set, n, v)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", v.NodeSet, v.Type, err)
		}
	}
	fmt.Fprintf(&e.buf, header, strings.Join(sources, " and "))
	e.p("package %s", f.Package)
	e.buf.Write(body.buf.Bytes())
	return format.Source(e.buf.Bytes())
}

// transitions emits the Transitions of the state machine n: its components
// with a FromState and a ToState: "Each valid Transition shall have exactly one
// FromState Reference and exactly one ToState Reference" (OPC 10000-16
// §4.4.11).
func (e *emitter) transitions(set *nodeset.Set, n *nodeset.Node, v membersVar) error {
	e.p("")
	e.p("// %s are the Transitions of %s by", v.Name, v.Type)
	e.p("// {FromState, ToState}, NodeIds of namespace 0.")
	e.p("var %s = map[[2]uint32]uint32{", v.Name)
	count := 0
	for _, c := range set.Related(n, nodeset.HasComponent, true) {
		t := set.Node(c)
		if t == nil {
			continue
		}
		from, to := set.Related(t, nodeset.FromState, true), set.Related(t, nodeset.ToState, true)
		if len(from) == 0 && len(to) == 0 {
			continue
		}
		if len(from) != 1 || len(to) != 1 {
			return fmt.Errorf("the Transition %s has %d FromStates and %d ToStates", t.BrowseName, len(from), len(to))
		}
		ids := make([]uint32, 0, 3)
		for _, node := range []string{from[0], to[0], t.NodeID} {
			id, err := numericID(set, node, "")
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		e.p("{%d, %d}: %d, // %s", ids[0], ids[1], ids[2], goname.Format(t.BrowseName))
		count++
	}
	e.p("}")
	if count == 0 {
		return fmt.Errorf("no Transitions")
	}
	return nil
}

// mandatory emits the mandatory children of n in its namespace, not those of
// its supertypes.
func (e *emitter) mandatory(set *nodeset.Set, n *nodeset.Node, v membersVar) error {
	var names []string
	for _, r := range n.References {
		c := set.Node(r.Target)
		if !r.IsForward || c == nil || set.ModellingRule(c) != nodeset.ModellingRuleMandatory {
			continue
		}
		names = append(names, localName(c.BrowseName))
	}
	if len(names) == 0 {
		return fmt.Errorf("no mandatory children")
	}
	slices.Sort(names)
	e.p("")
	e.p("// %s are the mandatory children of %s.", v.Name, v.Type)
	e.p("var %s = []string{", v.Name)
	for _, name := range names {
		e.p("%q,", name)
	}
	e.p("}")
	return nil
}
