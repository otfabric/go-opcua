// SPDX-License-Identifier: MIT

package main

import (
	"encoding/xml"
	"fmt"
	"go/format"
	"maps"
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
	// Key, if set, makes the variable a map of a state machine whose
	// application numbers its states: by StateNumber of type Key, the name
	// and the identifier of the States, or with Transitions, by
	// TransitionNumber, those of the Transitions with the StateNumbers of
	// FromState and ToState and the identifier of the effect, all NodeIds of
	// Namespace (OPC 10000-16 §4.4.9, §4.4.11, §4.4.15). Elem is the type of
	// an element, which has these in this order.
	Key, Elem string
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
		Package: "fxcm",
		Out:     "uafx/fxcm/statemachine_gen.go",
		Vars: []membersVar{
			{NodeSet: cmNodeSet, Namespace: cmNamespace, Type: "ConnectionConfigurationSetStateMachineType", Name: "states", Key: "State", Elem: "stateInfo"},
			{NodeSet: cmNodeSet, Namespace: cmNamespace, Type: "ConnectionConfigurationSetStateMachineType", Name: "transitions", Transitions: true, Key: "Transition", Elem: "transitionInfo"},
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
		if v.Key != "" {
			err = body.numbered(set, n, v)
		} else if v.Transitions {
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
	ts, err := transitionsOf(set, n)
	if err != nil {
		return err
	}
	for _, t := range ts {
		ids := make([]uint32, 0, 3)
		for _, node := range []string{t.from, t.to, t.NodeID} {
			id, err := numericID(set, node, "")
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		e.p("{%d, %d}: %d, // %s", ids[0], ids[1], ids[2], goname.Format(t.BrowseName))
	}
	e.p("}")
	return nil
}

// transition is a Transition of a state machine with the NodeIds of its states.
type transition struct {
	*nodeset.Node
	from, to string
}

// transitionsOf returns the Transitions of the state machine n.
func transitionsOf(set *nodeset.Set, n *nodeset.Node) ([]transition, error) {
	var out []transition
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
			return nil, fmt.Errorf("the Transition %s has %d FromStates and %d ToStates", t.BrowseName, len(from), len(to))
		}
		out = append(out, transition{t, from[0], to[0]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no Transitions")
	}
	return out, nil
}

// numbered emits the States or Transitions of the state machine n by number, in
// the order of their numbers.
func (e *emitter) numbered(set *nodeset.Set, n *nodeset.Node, v membersVar) error {
	rows := map[uint32]string{}
	states := map[string]uint32{}
	for _, c := range set.Related(n, nodeset.HasComponent, true) {
		s := set.Node(c)
		num, ok, err := numberOf(set, s, "StateNumber")
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		id, err := numericID(set, c, v.Namespace)
		if err != nil {
			return err
		}
		states[set.Resolve(c)] = num
		rows[num] = fmt.Sprintf("{%q, %d}", localName(s.BrowseName), id)
	}
	what := "States"
	if v.Transitions {
		what, rows = "Transitions", map[uint32]string{}
		ts, err := transitionsOf(set, n)
		if err != nil {
			return err
		}
		for _, t := range ts {
			num, ok, err := numberOf(set, t.Node, "TransitionNumber")
			if err != nil {
				return err
			}
			from, to := states[set.Resolve(t.from)], states[set.Resolve(t.to)]
			effects := set.Related(t.Node, nodeset.HasEffect, true)
			if !ok || from == 0 || to == 0 || len(effects) != 1 {
				return fmt.Errorf("the Transition %s has no TransitionNumber, no StateNumbers of its states or %d effects", t.BrowseName, len(effects))
			}
			id, err := numericID(set, t.NodeID, v.Namespace)
			if err != nil {
				return err
			}
			event, err := numericID(set, effects[0], v.Namespace)
			if err != nil {
				return err
			}
			rows[num] = fmt.Sprintf("{%q, %d, %d, %d, %d}", localName(t.BrowseName), from, to, id, event)
		}
	}
	if len(rows) == 0 {
		return fmt.Errorf("no %s", what)
	}
	e.p("")
	e.p("// %s are the %s of %s by number.", v.Name, what, v.Type)
	e.p("var %s = map[%s]%s{", v.Name, v.Key, v.Elem)
	for _, num := range slices.Sorted(maps.Keys(rows)) {
		e.p("%d: %s,", num, rows[num])
	}
	e.p("}")
	return nil
}

// numberOf returns the value of the Property of n, the StateNumber of a State or
// the TransitionNumber of a Transition (OPC 10000-16 §4.4.9, §4.4.11); ok is false
// if it has none.
func numberOf(set *nodeset.Set, n *nodeset.Node, property string) (num uint32, ok bool, err error) {
	if n == nil {
		return 0, false, nil
	}
	for _, id := range set.Related(n, nodeset.HasProperty, true) {
		p := set.Node(id)
		if p == nil || localName(p.BrowseName) != property || p.Value == nil {
			continue
		}
		if err := xml.Unmarshal([]byte(p.Value.XML), &num); err != nil {
			return 0, false, fmt.Errorf("%s of %s: %w", property, n.BrowseName, err)
		}
		return num, true, nil
	}
	return 0, false, nil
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
