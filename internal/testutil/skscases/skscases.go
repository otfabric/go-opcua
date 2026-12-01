// SPDX-License-Identifier: MIT

// Package skscases has the SecurityKeyServices of two objects of a PubSub
// configuration that use the same SecurityGroupId (OPC 10000-14 §6.2.5.4): those that
// share the SecurityGroup of one Security Key Service, and those that name different
// ones.
package skscases

import "github.com/otfabric/go-opcua/ua"

// Case are the SecurityKeyServices of two objects, and the default ones.
type Case struct {
	Name               string
	A, B, Defaults     []*ua.EndpointDescription
	Shared             bool
	WithoutApplication bool // an element has no ApplicationUri, against Table 40
}

// Pull is the element of an SKS that keys are pulled from.
func Pull(uri string, urls ...string) *ua.EndpointDescription {
	return &ua.EndpointDescription{
		Server:            &ua.ApplicationDescription{ApplicationURI: uri, ApplicationName: &ua.LocalizedText{}, ApplicationType: ua.ApplicationTypeServer, DiscoveryURLs: urls},
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
	}
}

// Push is the element of an SKS that pushes the keys.
func Push(uri string) *ua.EndpointDescription {
	ep := Pull(uri)
	ep.Server.ApplicationType = ua.ApplicationTypeClient
	return ep
}

// Cases returns the cases.
func Cases() []Case {
	l := func(eps ...*ua.EndpointDescription) []*ua.EndpointDescription { return eps }
	const x, y, z = "urn:sks:x", "urn:sks:y", "urn:sks:z"
	other := Pull(x, "opc.tcp://x:4840")
	other.SecurityPolicyURI = ua.SecurityPolicyURIAes256Sha256RsaPss
	return []Case{
		{Name: "equal", A: l(Pull(x, "opc.tcp://x:4840")), B: l(Pull(x, "opc.tcp://x:4840")), Shared: true},
		{Name: "other order of the instances", A: l(Pull(x), Pull(y)), B: l(Pull(y), Pull(x)), Shared: true},
		{Name: "other discovery URLs", A: l(Pull(x, "opc.tcp://x1:4840")), B: l(Pull(x, "opc.tcp://x2:4840")), Shared: true},
		{Name: "instances of a transparent redundant set", A: l(Pull(x, "opc.tcp://x1:4840"), Pull(x, "opc.tcp://x2:4840")), B: l(Pull(x)), Shared: true},
		{Name: "other policy", A: l(Pull(x, "opc.tcp://x:4840")), B: l(other), Shared: true},
		{Name: "pulled and pushed", A: l(Pull(x)), B: l(Push(x)), Shared: true},
		{Name: "nil element", A: l(Pull(x)), B: l(nil, Pull(x)), Shared: true, WithoutApplication: true},
		{Name: "one empty, no default", A: l(Pull(x)), Shared: true},
		{Name: "both empty, no default", Shared: true},
		{Name: "one empty and the default", A: l(Pull(x)), Defaults: l(Pull(x, "opc.tcp://x:4840")), Shared: true},
		{Name: "both empty and the default", Defaults: l(Pull(x)), Shared: true},
		{Name: "both override the default", A: l(Pull(x)), B: l(Pull(x)), Defaults: l(Pull(y)), Shared: true},
		{Name: "no ApplicationUri, equal URLs", A: l(Pull("", "opc.tcp://a:1", "opc.tcp://b:1")), B: l(Pull("", "opc.tcp://b:1", "opc.tcp://a:1")), Shared: true, WithoutApplication: true},
		{Name: "no key from one", A: l(Pull(x)), B: l(Push("")), Shared: true, WithoutApplication: true},

		{Name: "another SKS", A: l(Pull(x)), B: l(Pull(y))},
		{Name: "another SKS, same URL", A: l(Pull(x, "opc.tcp://x:4840")), B: l(Pull(y, "opc.tcp://x:4840"))},
		{Name: "another SKS, pushed", A: l(Pull(x)), B: l(Push(y))},
		{Name: "another set", A: l(Pull(x), Pull(y)), B: l(Pull(x), Pull(z))},
		{Name: "a set and one of it", A: l(Pull(x), Pull(y)), B: l(Pull(x))},
		{Name: "another than the default", A: l(Pull(x)), Defaults: l(Pull(y))},
		{Name: "no ApplicationUri, other URLs", A: l(Pull("", "opc.tcp://a:1")), B: l(Pull("", "opc.tcp://b:1")), WithoutApplication: true},
		{Name: "no ApplicationUri in one", A: l(Pull(x, "opc.tcp://x:4840")), B: l(Pull("", "opc.tcp://x:4840")), WithoutApplication: true},
	}
}
