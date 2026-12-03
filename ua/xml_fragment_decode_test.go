// SPDX-License-Identifier: MIT

package ua

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// xmlFragmentCarrier puts the content of an XmlElement, or the body of an
// ExtensionObject of a type that is not registered, into a document of one of
// the places of a value that hold one.
type xmlFragmentCarrier struct {
	name   string
	doc    func(fragment string) string
	target func() any
}

// unknownBody is an ExtensionObject of a type that is not registered.
func unknownBody(fragment string) string {
	return `<ExtensionObject><TypeId><Identifier>ns=2;i=1</Identifier></TypeId><Body>` + fragment + `</Body></ExtensionObject>`
}

func xmlFragmentCarriers() []xmlFragmentCarrier {
	el := func(f string) string { return `<XmlElement>` + f + `</XmlElement>` }
	return []xmlFragmentCarrier{
		{"ExtensionObject body", unknownBody, func() any { return new(ExtensionObject) }},
		{"XmlElement", el, func() any { return new(XMLElement) }},
		{"XmlElement pointer", el, func() any { return new(*XMLElement) }},
		{"Variant", func(f string) string { return `<Variant><Value>` + el(f) + `</Value></Variant>` }, func() any { return new(Variant) }},
		{"array", func(f string) string {
			return `<Variant><Value><ListOfXmlElement><XmlElement><a/></XmlElement>` + el(f) + `</ListOfXmlElement></Value></Variant>`
		}, func() any { return new(Variant) }},
		{"matrix", func(f string) string {
			return `<Variant><Value><Matrix><Dimensions><Int32>1</Int32><Int32>2</Int32></Dimensions><Elements><XmlElement/>` + el(f) + `</Elements></Matrix></Value></Variant>`
		}, func() any { return new(Variant) }},
		{"DataValue", func(f string) string {
			return `<DataValue><Value><Value>` + el(f) + `</Value></Value><StatusCode><Code>0</Code></StatusCode></DataValue>`
		}, func() any { return new(DataValue) }},
		{"nested ExtensionObject", func(f string) string {
			return `<Variant><Value><ListOfExtensionObject>` + unknownBody(f) + `</ListOfExtensionObject></Value></Variant>`
		}, func() any { return new(Variant) }},
		{"structure in an ExtensionObject", func(f string) string {
			return `<ExtensionObject><TypeId><Identifier>i=596</Identifier></TypeId><Body><LiteralOperand><Value><Value>` + el(f) + `</Value></Value></LiteralOperand></Body></ExtensionObject>`
		}, func() any { return new(ExtensionObject) }},
		{"service message", func(f string) string {
			return `<ReadResponse><Results><DataValue><Value><Value>` + unknownBody(f) + `</Value></Value></DataValue></Results></ReadResponse>`
		}, func() any { return new(ReadResponse) }},
	}
}

// requireXMLFragmentRoundTrip decodes the document, which must succeed, and
// checks that the value encodes again, in XML with and without the default
// namespace and in UA Binary, and that the XML decodes to an equal value.
func requireXMLFragmentRoundTrip(t *testing.T, doc string, target func() any) any {
	t.Helper()
	v := target()
	require.NoError(t, DecodeXML([]byte(doc), v))
	_, err := Encode(v)
	require.NoError(t, err, "UA Binary")
	for _, opts := range [][]CodecOption{nil, {WithoutXMLNamespace()}} {
		out, err := EncodeXML(v, opts...)
		require.NoError(t, err)
		again := target()
		require.NoError(t, DecodeXML(out, again), "%s", out)
		require.Equal(t, v, again, "%s", out)
	}
	return v
}

// TestXMLDecodeFragmentLikeEncode: DecodeXML accepts the content of an
// XmlElement and the body of an ExtensionObject of a type that is not
// registered exactly when EncodeXML writes it, in every place that holds one.
func TestXMLDecodeFragmentLikeEncode(t *testing.T) {
	deep := strings.Repeat("<a>", 60) + "t" + strings.Repeat("</a>", 60)
	tests := []struct {
		name     string
		fragment string
		ok       bool
	}{
		{"element", `<x a="1">t</x>`, true},
		{"element of an unknown type in its namespace", `<u:T xmlns:u="urn:u"><u:A>1</u:A><u:B/></u:T>`, true},
		{"white space around the element", " \n\t<x/>\n ", true},
		{"comment", `<x><!-- c --></x>`, true},
		{"comment after the element", `<x/><!-- c -->`, true},
		{"CDATA", `<x><![CDATA[<y>&]]></x>`, true},
		{"processing instruction", `<x><?pi data?></x>`, true},
		{"processing instruction named like xml", `<x><?xml-stylesheet href="s"?></x>`, true},
		{"predefined and character entities", `<x>&amp;&lt;&gt;&quot;&apos;&#65;&#x42;</x>`, true},
		{"default namespace reset", `<x xmlns=""><y/></x>`, true},
		{"deep nesting within the limit", deep, true},

		{"malformed directive", `<x><!0></x>`, false},
		{"empty directive", `<x><!></x>`, false},
		{"DOCTYPE", `<x><!DOCTYPE y></x>`, false},
		{"DOCTYPE with an internal subset", `<x><!DOCTYPE y [<!ENTITY e "v">]></x>`, false},
		{"ENTITY declaration", `<x><!ENTITY e "v"></x>`, false},
		{"directive after the element", `<x/><!0>`, false},
		{"directive before the element", `<!0><x/>`, false},
		{"XML declaration", `<x><?xml version="1.0"?></x>`, false},
		{"XML declaration before the element", `<?xml version="1.0"?><x/>`, false},
		{"XML declaration in upper case", `<x><?XML version="1.0"?></x>`, false},
		{"undeclared entity", `<x>&e;</x>`, false},
		{"bare ampersand", `<x>a & b</x>`, false},
		{"unbalanced tags", `<x><y></x>`, false},
		{"unclosed element", `<x><y>`, false},
		{"stray end tag", `<x/></y>`, false},
		{"unterminated comment", `<x><!-- c</x>`, false},
		{"unterminated CDATA", `<x><![CDATA[c</x>`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The encoder decides what a fragment may be.
			_, encErr := EncodeXML(XMLElement(tt.fragment))
			if tt.ok {
				require.NoError(t, encErr)
			} else {
				require.ErrorIs(t, encErr, StatusBadEncodingError)
			}
			for _, c := range xmlFragmentCarriers() {
				t.Run(c.name, func(t *testing.T) {
					doc := c.doc(tt.fragment)
					if !tt.ok {
						err := DecodeXML([]byte(doc), c.target())
						require.ErrorIs(t, err, StatusBadDecodingError, "%s", doc)
						return
					}
					requireXMLFragmentRoundTrip(t, doc, c.target)
				})
			}
		})
	}
}

// TestXMLDecodeUnknownBodyUnchanged: the body of an ExtensionObject of a type
// that is not registered is kept as it is and written back as it was read.
func TestXMLDecodeUnknownBodyUnchanged(t *testing.T) {
	for _, body := range []string{
		`<u:T xmlns:u="urn:u"><u:A>1</u:A></u:T>`,
		` <T a="1"><!-- c --><![CDATA[<]]>&amp;<?pi x?></T> `,
		`<T xmlns=""/>`,
	} {
		v := requireXMLFragmentRoundTrip(t, unknownBody(body), func() any { return new(ExtensionObject) }).(*ExtensionObject)
		require.Equal(t, uint8(ExtensionObjectXML), v.EncodingMask)
		require.Equal(t, XMLElement(body), *v.Value.(*XMLElement))
		out, err := EncodeXML(v, WithoutXMLNamespace())
		require.NoError(t, err)
		require.Equal(t, unknownBody(body), string(out))
	}
}

// TestXMLDecodeFragmentNesting: the nesting limit holds inside an XmlElement
// and an XML body as everywhere else.
func TestXMLDecodeFragmentNesting(t *testing.T) {
	for _, c := range xmlFragmentCarriers() {
		doc := c.doc(strings.Repeat("<a>", DefaultCodecMaxDepth) + strings.Repeat("</a>", DefaultCodecMaxDepth))
		err := DecodeXML([]byte(doc), c.target())
		require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded, c.name)
	}
}

// FuzzXMLFragment puts the input into each place that holds the content of an
// XmlElement or an XML body. Whatever DecodeXML accepts encodes again, and the
// encoding decodes to an equal value; whatever it refuses is a decoding error
// or a limit.
func FuzzXMLFragment(f *testing.F) {
	for _, seed := range []string{
		`<x a="1">t</x>`, `<x><!0></x>`, `<x><!-- c --></x>`, `<x><![CDATA[<y>]]></x>`, `<x><?pi d?></x>`,
		`<x><?xml version="1.0"?></x>`, `<x>&amp;&#65;</x>`, `<x xmlns=""><y/></x>`, `<x xmlns=""A=""/>`,
		`<u:T xmlns:u="urn:u"/>`, `<x/><!0>`, `</XmlElement><XmlElement>`, `t`, ``,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, fragment string) {
		for _, c := range xmlFragmentCarriers() {
			doc := c.doc(fragment)
			if err := DecodeXML([]byte(doc), c.target()); err != nil {
				if !errors.Is(err, StatusBadDecodingError) && !errors.Is(err, StatusBadEncodingLimitsExceeded) {
					t.Fatalf("%s: %v", c.name, err)
				}
				continue
			}
			requireXMLFragmentRoundTrip(t, doc, c.target)
		}
	})
}
