// SPDX-License-Identifier: MIT

package fxcm

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// commAC returns the run and AutomationComponent of the PubSub configuration cfg
// on testTarget (urn:a is 2, urn:b is 3); in the set urn:b is 1 and urn:a 2, 3 is
// not on the server and 4 the Translation namespace.
func commAC(cfg *ua.PubSubConfiguration2DataType) (*run, *acRun) {
	return &run{m: &Manager{}, cfg: &Config{conf: &uafx.ConnectionConfigurationSetConf{}}}, &acRun{
		t: testTarget(nil),
		ac: &automationComponent{
			server: &serverAddress{ns: namespaceScope{uaNamespace, "urn:b", "urn:a", "urn:missing", TranslationNamespace}},
			conf: &uafx.AutomationComponentConfigurationConf{CommunicationModelConfig: &uafx.PubSubCommunicationModelConfiguration{
				PubSubConfiguration: cfg,
				TranslationTable: []*uafx.NodeIDTranslation{{
					NodePlaceholder: ua.NewNumericNodeID(4, 1),
					PortableNode:    &uafx.PortableNodeIdentifier{Node: &ua.PortableNodeID{NamespaceURI: "urn:a", Identifier: ua.NewStringNodeID(0, "real")}},
				}},
			}},
		},
	}
}

func prop(ns uint16, key string, val any) *ua.KeyValuePair {
	return &ua.KeyValuePair{Key: &ua.QualifiedName{NamespaceIndex: ns, Name: key}, Value: ua.MustVariant(val)}
}

// TestPrepareCommIndexes: "The NamespaceIndex in the PubSubConfiguration will
// need to be updated to reflect the NamespaceIndexes in the addressed Server"
// (§6.16.3.2), in the keys and values of the properties as well.
func TestPrepareCommIndexes(t *testing.T) {
	t.Parallel()
	props := func(key, a, b uint16) []*ua.KeyValuePair {
		return []*ua.KeyValuePair{
			prop(key, "node", ua.NewFourByteNodeID(uint8(a), 7)),
			prop(0, "names", []*ua.QualifiedName{{NamespaceIndex: b, Name: "q"}, {Name: "z"}}),
			prop(key, "nested", []*ua.Variant{ua.MustVariant([]*ua.NodeID{ua.NewStringNodeID(a, "s"), ua.NewNumericNodeID(0, 5)})}),
			prop(key, "argument", ua.NewExtensionObject(&ua.Argument{DataType: ua.NewNumericNodeID(b, 4), Description: &ua.LocalizedText{}})),
			prop(key, "local", &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(a, 3)}),
			prop(key, "uri", ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 3), "urn:x", 0)),
			prop(key, "server", ua.NewExpandedNodeID(ua.NewNumericNodeID(1, 3), "", 1)),
			prop(key, "bytes", []byte{1}),
			prop(key, "time", time.Unix(0, 0).UTC()),
			prop(key, "null", nil),
		}
	}
	// config is the configuration with the index b of urn:b and a of urn:a.
	config := func(b, a uint16) *ua.PubSubConfiguration2DataType {
		meta := func(namespaces ...string) *ua.DataSetMetaDataType {
			ns := b
			if len(namespaces) > 0 {
				ns = 1 // of the DataSetMetaData
			}
			return &ua.DataSetMetaDataType{Namespaces: namespaces, Fields: []*ua.FieldMetaData{{Name: "f", DataType: ua.NewNumericNodeID(ns, 9), Properties: []*ua.KeyValuePair{prop(ns, "p", int32(1))}}}}
		}
		return &ua.PubSubConfiguration2DataType{
			ConfigurationProperties: props(b, a, b),
			PublishedDataSets: []*ua.PublishedDataSetDataType{{
				Name: "P", DataSetMetaData: meta(), ExtensionFields: props(a, b, a),
				DataSetSource: ua.NewExtensionObject(&ua.PublishedDataItemsDataType{PublishedData: []*ua.PublishedVariableDataType{{
					PublishedVariable: ua.NewNumericNodeID(a, 1), MetaDataProperties: []*ua.QualifiedName{{NamespaceIndex: b, Name: "EngineeringUnits"}},
				}}}),
			}},
			Connections: []*ua.PubSubConnectionDataType{{
				ConnectionProperties: props(b, a, b),
				WriterGroups: []*ua.WriterGroupDataType{{
					GroupProperties: props(b, b, a),
					DataSetWriters:  []*ua.DataSetWriterDataType{{DataSetWriterProperties: props(a, a, b)}},
				}},
				ReaderGroups: []*ua.ReaderGroupDataType{{DataSetReaders: []*ua.DataSetReaderDataType{{
					DataSetMetaData: meta("urn:other"), DataSetReaderProperties: props(b, a, b),
				}}}},
			}},
		}
	}
	x, a := commAC(config(1, 2))
	cm, err := x.prepareComm(t.Context(), a)
	require.NoError(t, err)
	// the compared forms: JSON has one spelling of a NodeId
	doc := func(v any) string {
		b, err := ua.EncodeJSON(v)
		require.NoError(t, err)
		return string(b)
	}
	assert.Equal(t, doc(config(3, 2)), doc(cm.cfg))

	// the configuration of the set itself stays
	set := a.ac.conf.CommunicationModelConfig.(*uafx.PubSubCommunicationModelConfiguration).PubSubConfiguration
	assert.Equal(t, doc(config(1, 2)), doc(set))

	// a placeholder in a value
	x, a = commAC(&ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{prop(0, "n", ua.NewNumericNodeID(4, 1))}})
	cm, err = x.prepareComm(t.Context(), a)
	require.NoError(t, err)
	assert.Equal(t, "ns=2;s=real", cm.cfg.ConfigurationProperties[0].Value.NodeID().String())

	unresolved := Failure{uafx.FxErrorResolvingNamespacesError, ua.StatusBadNoMatch}
	for name, tc := range map[string]struct {
		p    *ua.KeyValuePair
		want Failure
	}{
		"key of a namespace the server has not":    {prop(3, "k", int32(1)), unresolved},
		"key beyond the Namespaces":                {prop(9, "k", int32(1)), unresolved},
		"NodeId of a namespace the server has not": {prop(0, "k", ua.NewNumericNodeID(3, 1)), unresolved},
		"NodeId beyond the Namespaces":             {prop(0, "k", []*ua.NodeID{ua.NewNumericNodeID(9, 1)}), unresolved},
		"unknown placeholder":                      {prop(0, "k", ua.NewNumericNodeID(4, 2)), Failure{uafx.FxErrorResolvingPathsError, ua.StatusBadNoMatch}},
	} {
		x, a := commAC(&ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{tc.p}})
		_, err := x.prepareComm(t.Context(), a)
		assert.Equal(t, tc.want, fxOf(t, err), name)
	}
	x, a = commAC(&ua.PubSubConfiguration2DataType{PublishedDataSets: []*ua.PublishedDataSetDataType{{
		DataSetSource: ua.NewExtensionObject(&ua.PublishedDataItemsDataType{PublishedData: []*ua.PublishedVariableDataType{{PublishedVariable: ua.NewNumericNodeID(9, 1)}}}),
	}}})
	_, err = x.prepareComm(t.Context(), a)
	assert.Equal(t, unresolved, fxOf(t, err))
}
