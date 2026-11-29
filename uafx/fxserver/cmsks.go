// SPDX-License-Identifier: MIT

package fxserver

import (
	"reflect"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
)

// The SKS configuration of a set (§6.8.2 Table 89): the Variable
// SecurityKeyServer with its SelectionLists (§9.3.2), SecurityGroups and
// PubSubKeyPushTargets. They are Optional: a set whose configuration has none
// of them has no such Variable.

// sksOf returns the SecurityKeyServer of a set, nil for one without SKS
// configuration (Table F.1: null). The field is a structure, whose null is
// its default value (Part 6 §5.2.6).
func sksOf(c *conf) *uafx.SecurityKeyServerAddressConf {
	if s := c.SecurityKeyServer; s != nil && !reflect.ValueOf(*s).IsZero() {
		return s
	}
	return nil
}

// securityKeys adds the Variables of the SKS configuration.
func (p *projector) securityKeys(obj *server.Node, sid string, c *conf) error {
	s := sksOf(c)
	if s == nil {
		return nil
	}
	at := func(c *conf) *uafx.SecurityKeyServerAddressConf {
		if s := sksOf(c); s != nil {
			return s
		}
		return &uafx.SecurityKeyServerAddressConf{}
	}
	cmNS := p.c.ns.CM
	ssid := sid + ".SecurityKeyServer"
	x, err := p.v(obj, ssid, qn(cmNS, "SecurityKeyServer"), ua.NewNumericNodeID(cmNS, fxcmid.SecurityKeyServerAddressDataType), -1,
		ua.NewNumericNodeID(cmNS, fxcmid.SecurityKeyServerAddressType), false, func(v *cmView) any {
			// Its value has the values selected in its components (§9.3.2).
			s := at(v.conf)
			return p.structure(&uafx.SecurityKeyServerAddress{Address: s.Address, SecurityPolicyURI: s.SecurityPolicyURI,
				ServerURI: s.ServerURI, UsePushModel: s.UsePushModel})
		})
	if err != nil {
		return err
	}
	n := p.c.srv.Node(x.id)
	for _, f := range []struct {
		name string
		dt   uint32
		s    selection
	}{
		{"Address", id.URIString, strSel(func(c *conf) (*string, []string, *bool) {
			s := at(c)
			return &s.Address, s.AddressSelection, s.AddressModify
		})},
		{"SecurityPolicyUri", id.String, strSel(func(c *conf) (*string, []string, *bool) {
			// "RestrictToList shall be set to TRUE" (§9.3.2).
			s := at(c)
			return &s.SecurityPolicyURI, s.SecurityPolicyURISelection, nil
		})},
		{"ServerUri", id.URIString, strSel(func(c *conf) (*string, []string, *bool) {
			s := at(c)
			return &s.ServerURI, s.ServerURISelection, s.ServerURIModify
		})},
	} {
		if _, err := p.sel(n, ssid, f.name, dt0(f.dt), f.s); err != nil {
			return err
		}
	}
	if _, err := p.v(n, ssid+".UsePushModel", qn(cmNS, "UsePushModel"), dt0(id.Boolean), -1, dt0(id.BaseDataVariableType), false,
		func(v *cmView) any { return at(v.conf).UsePushModel }); err != nil {
		return err
	}
	if s.SecurityGroups != nil {
		if _, err := p.v(obj, sid+".SecurityGroups", qn(cmNS, "SecurityGroups"), dt0(id.SecurityGroupDataType), 1, dt0(id.BaseDataVariableType), false,
			func(v *cmView) any { return securityGroups(at(v.conf).SecurityGroups) }); err != nil {
			return err
		}
	}
	if s.PubSubKeyPushTargets != nil {
		if _, err := p.v(obj, sid+".PubSubKeyPushTargets", qn(cmNS, "PubSubKeyPushTargets"), dt0(id.PubSubKeyPushTargetDataType), 1, dt0(id.BaseDataVariableType), false,
			func(v *cmView) any { return pushTargets(at(v.conf).PubSubKeyPushTargets) }); err != nil {
			return err
		}
	}
	return nil
}

// structure encodes a structure of the UAFX NodeSets as the value of a
// Variable.
func (p *projector) structure(s uafx.Structure) any {
	eo, err := uafx.EncodeStructure(s, p.c.idx())
	if err != nil {
		return nil
	}
	return eo
}

// securityGroups and pushTargets are the values of the Variables. The values
// of the properties are left out, their keys kept. Library interpretation:
// what they hold is vendor-specific (Part 14 §6.2.12.2, §6.2.12.3) and may be
// a secret, and no clause restricts who reads the Variables.
func securityGroups(gs []*ua.SecurityGroupDataType) []*ua.ExtensionObject {
	out := make([]*ua.ExtensionObject, 0, len(gs))
	for _, g := range gs {
		if g == nil {
			g = &ua.SecurityGroupDataType{}
		}
		cp := *g
		cp.GroupProperties = keysOf(g.GroupProperties)
		out = append(out, ua.NewExtensionObject(&cp))
	}
	return out
}

func pushTargets(ts []*ua.PubSubKeyPushTargetDataType) []*ua.ExtensionObject {
	out := make([]*ua.ExtensionObject, 0, len(ts))
	for _, t := range ts {
		if t == nil {
			t = &ua.PubSubKeyPushTargetDataType{}
		}
		cp := *t
		cp.PushTargetProperties = keysOf(t.PushTargetProperties)
		out = append(out, ua.NewExtensionObject(&cp))
	}
	return out
}

// keysOf returns the properties with null values.
func keysOf(props []*ua.KeyValuePair) []*ua.KeyValuePair {
	var out []*ua.KeyValuePair
	for _, p := range props {
		if p != nil {
			out = append(out, &ua.KeyValuePair{Key: p.Key, Value: ua.MustVariant(nil)})
		}
	}
	return out
}
