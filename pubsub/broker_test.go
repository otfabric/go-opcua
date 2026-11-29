// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestBrokerJSONWithMetaData(t *testing.T) {
	t.Parallel()
	for _, mapping := range []MessageMapping{MappingJSON, MappingUADP} {
		t.Run(map[MessageMapping]string{MappingJSON: "json", MappingUADP: "uadp"}[mapping], func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds := NewMemoryDataSource()
			require.NoError(t, ds.Set(nodeA, int32(1)))
			require.NoError(t, ds.Set(nodeB, int32(2)))
			require.NoError(t, ds.Set(nodeC, int32(3)))
			own := SetWriterQueue(DataSetWriter("own", 2, "pds"), "plant/own", "plant/own/meta")
			own.TransportSettings.Value.(*ua.BrokerDataSetWriterTransportDataType).MetaDataUpdateTime = 30
			var wg *ua.WriterGroupDataType
			if mapping == MappingJSON {
				wg = JSONWriterGroup("wg", 1, 10*time.Millisecond, "plant/data", DataSetWriter("shared", 1, "pds"), own)
			} else {
				wg = WriterGroup("wg", 1, 10*time.Millisecond, DataSetWriter("shared", 1, "pds"), own)
				wg.TransportSettings = ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: "plant/data", RequestedDeliveryGuarantee: ua.BrokerTransportQoSBestEffort})
			}
			pub := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")}, AttachWriterGroups(brokerConnection("pub", url, "publisher-1", mapping), wg)),
				WithDataSource(ds))
			require.Eventually(t, func() bool {
				var meta, data, ownq bool
				for _, s := range bus.sentTo(url) {
					switch s.Topic {
					case "plant/own/meta":
						meta = s.Retain && s.QoS == 1
					case "plant/data":
						data = true
						if mapping == MappingUADP {
							require.Zero(t, s.QoS)
						} else {
							require.Equal(t, byte(1), s.QoS)
						}
					case "plant/own":
						ownq = true
					}
				}
				return meta && data && ownq
			}, 2*time.Second, time.Millisecond)

			// A late subscriber without metadata learns it from the retained
			// announcement.
			rec := &recorder{}
			sub := start(t, NewConfiguration(nil, AttachReaderGroups(brokerConnection("sub", url, nil, mapping),
				ReaderGroup("rg",
					SetReaderQueue(DataSetReader("r", "publisher-1", 0, 2, nil), "plant/+", "plant/own/meta"),
					SetReaderQueue(DataSetReader("other", "publisher-2", 0, 0, nil), "plant/data", ""),
				))), WithDataSetHandler(rec.handler))
			require.Eventually(t, func() bool {
				for _, d := range rec.dataSets() {
					if d.ReaderName == "r" && d.Fields[0].Name == "a" && d.Complete {
						return true
					}
				}
				return false
			}, 2*time.Second, time.Millisecond)
			for _, d := range rec.dataSets() {
				require.Equal(t, "r", d.ReaderName)
				require.Equal(t, uint16(2), d.DataSetWriterID)
				require.Equal(t, "publisher-1", d.PublisherID.Str)
			}
			// JSON DataSetMessages carry their field names, so with the JSON
			// mapping a data message can be complete before the retained
			// announcement has arrived: wait for the metadata on its own.
			rid := mustID(t, sub, KindDataSetReader, mustID(t, sub, KindReaderGroup, mustID(t, sub, KindConnection, Root, "sub"), "rg"), "r")
			require.Eventually(t, func() bool {
				cfg, err := sub.DataSetReaderConfig(rid)
				require.NoError(t, err)
				return len(cfg.DataSetMetaData.Fields) == 3
			}, 2*time.Second, time.Millisecond)
			st, err := sub.Status(rid)
			require.NoError(t, err)
			require.Positive(t, st.Counters.MetaDataReceived)
			pst, err := pub.Status(Root)
			require.NoError(t, err)
			require.GreaterOrEqual(t, pst.Counters.MetaDataSent, uint64(1))
		})
	}
}

// TestMessageMapping: "The TransportProfileUri parameter … indicates the
// transport protocol mapping and the message mapping used" (Part 14 §6.2.7.2):
// MessageSettings of the other mapping are refused.
func TestMessageMapping(t *testing.T) {
	t.Parallel()
	pds := []*ua.PublishedDataSetDataType{testPDS("pds")}
	validate := func(c *ua.PubSubConnectionDataType, wg *ua.WriterGroupDataType, r *ua.DataSetReaderDataType) error {
		if wg != nil {
			c = AttachWriterGroups(c, wg)
		}
		if r != nil {
			c = AttachReaderGroups(c, ReaderGroup("rg", r))
		}
		return Validate(NewConfiguration(pds, c))
	}
	jsonGroup := func() *ua.WriterGroupDataType { return JSONWriterGroup("wg", 1, time.Second, "q") }
	uadpGroup := func() *ua.WriterGroupDataType {
		wg := jsonGroup()
		wg.MessageSettings = WriterGroup("", 1, time.Second).MessageSettings
		return wg
	}
	reader := func(ms any) *ua.DataSetReaderDataType {
		r := DataSetReader("r", nil, 0, 0, nil)
		r.MessageSettings = ua.NewExtensionObject(ms)
		return r
	}
	url := memURL(t)
	broker := func(m MessageMapping) *ua.PubSubConnectionDataType { return brokerConnection("c", url, uint16(1), m) }
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"JSON group":             {validate(broker(MappingJSON), jsonGroup(), nil), ""},
		"UADP group":             {validate(broker(MappingUADP), uadpGroup(), nil), ""},
		"JSON group of UADP":     {validate(broker(MappingUADP), jsonGroup(), nil), "JSON MessageSettings do not fit the TransportProfileUri"},
		"UADP group of JSON":     {validate(broker(MappingJSON), uadpGroup(), nil), "UADP MessageSettings do not fit the TransportProfileUri"},
		"JSON group on datagram": {validate(memConnection("c", url, uint16(1)), jsonGroup(), nil), "the JSON message mapping needs a broker transport"},
		"JSON reader":            {validate(broker(MappingJSON), nil, SetReaderQueue(reader(&ua.JSONDataSetReaderMessageDataType{}), "q", "")), ""},
		"UADP reader":            {validate(broker(MappingUADP), nil, SetReaderQueue(reader(&ua.UADPDataSetReaderMessageDataType{}), "q", "")), ""},
		"JSON reader of UADP":    {validate(broker(MappingUADP), nil, SetReaderQueue(reader(&ua.JSONDataSetReaderMessageDataType{}), "q", "")), "JSON MessageSettings do not fit the TransportProfileUri"},
		"UADP reader of JSON":    {validate(broker(MappingJSON), nil, SetReaderQueue(reader(&ua.UADPDataSetReaderMessageDataType{}), "q", "")), "UADP MessageSettings do not fit the TransportProfileUri"},
		"JSON reader, datagram":  {validate(memConnection("c", url, uint16(1)), nil, reader(&ua.JSONDataSetReaderMessageDataType{})), "JSON MessageSettings do not fit the TransportProfileUri"},
	} {
		if tc.want == "" {
			require.NoError(t, tc.err, name)
		} else {
			require.ErrorContains(t, tc.err, tc.want, name)
		}
	}
}

func TestBrokerValidation(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")}, brokerConnection("c", url, uint16(1), MappingJSON)))
	conn := mustID(t, p, KindConnection, Root, "c")
	nq := WriterGroup("nq", 1, time.Second)
	nq.MessageSettings = nil // those of the mapping
	wg, err := p.AddWriterGroup(conn, nq)
	require.NoError(t, err)
	_, err = p.AddDataSetWriter(wg, DataSetWriter("w", 1, "pds"))
	require.ErrorContains(t, err, "QueueName")
	rg, err := p.AddReaderGroup(conn, ReaderGroup("rg"))
	require.NoError(t, err)
	_, err = p.AddDataSetReader(rg, DataSetReader("r", nil, 0, 0, nil))
	require.ErrorContains(t, err, "QueueName")
}
