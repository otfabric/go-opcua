# PubSub (Part 14)

OPC UA PubSub sends data from publishers to any number of subscribers without
sessions: a publisher samples a *DataSet* at a fixed interval and sends it as a
*NetworkMessage* over UDP, raw Ethernet or through an MQTT or AMQP broker,
and subscribers pick the DataSets they are interested in from what arrives. go-opcua implements both
sides, standalone (no OPC UA server needed) and inside the server, where
published fields come from the address space and received fields are written
to variables.

| Area | Supported |
|------|-----------|
| Message mappings | UADP (binary) and JSON (`ua-data`, `ua-metadata`, `ua-status`) |
| Transports | UDP unicast, multicast and broadcast (`opc.udp://`), Ethernet with UADP (`opc.eth://`, Linux, macOS, FreeBSD), MQTT 3.1.1 and 5.0 (`mqtt://`, `mqtts://`) with UADP or JSON, QoS 0, 1 and 2, AMQP 1.0 (`amqp://`, `amqps://`) with UADP or JSON |
| UADP field encodings | Variant, DataValue, RawData |
| DataSetMessages | key frames, delta frames, keep-alive, events (PublishedEvents) |
| Message security | Sign and SignAndEncrypt with PubSub-Aes128-CTR and PubSub-Aes256-CTR (UADP) |
| Keys | static keys, Security Key Service (SKS) server with the pull and the push model (PubSubKeyPushTargets), SKS pull client, SetSecurityKeys target |
| Configuration | the standard `ua.PubSubConfigurationDataType`, builders for common setups, runtime add / remove / enable / disable |
| Information model | `Server/PublishSubscribe` with connections, groups, writers, readers, published data sets, status and the configuration methods |
| Diagnostics | Part 14 §9.1.11 diagnostics objects on PublishSubscribe and every connection, group, writer and reader (`pubsub.Diagnostics`, Reset, DiagnosticsLevel) |
| Remote configuration | package `pubsub/remote` calls the PubSub methods of any Part 14 server |
| UADP chunks and discovery | chunked NetworkMessages with bounded reassembly, discovery probes and announcements (see below) |
| Actions | PubSub Actions (request / response, Part 14 §6.2.11.2): Responder and Requestor over UDP, MQTT and AMQP, UADP (secured) and JSON (see below) |
| Not implemented | AMQP over WebSockets (`wss://`) |

Interoperability is tested in both directions against open62541 v1.5.11 and
the Opc.Ua.PubSub runtime of UA-.NETStandard 2.0.4 (see the interop ledger,
profile `pubsub`); the AMQP transport is tested through RabbitMQ 4 and ActiveMQ
Artemis. Eclipse Milo 1.2.0, async-opcua 0.20.1 and opcua-asyncio have no PubSub
in the interop suite (PubSub is a commercial add-on for node-opcua).

## Packages

| Package | Contents |
|---------|----------|
| `pubsub` | runtime: publishers, subscribers, state machine, builders |
| `pubsub/message` | encoding-independent NetworkMessage / DataSetMessage model |
| `pubsub/uadp` | UADP message mapping incl. message security |
| `pubsub/jsonmsg` | JSON message mapping |
| `pubsub/transport`, `/udp`, `/eth`, `/mqtt`, `/amqp` | transport registry and the UDP, Ethernet, MQTT and AMQP transports |
| `pubsub/security` | security policies, key rings, the key service (SKS logic) |
| `pubsub/sks` | SKS client: GetSecurityKeys, SetSecurityKeys, a key source that pulls and refreshes |
| `pubsub/remote` | client helpers for the PublishSubscribe methods of a server |

The configuration model is the generated one in package `ua`
(`PubSubConfigurationDataType`, `WriterGroupDataType`,
`UADPWriterGroupMessageDataType`, `DataSetMetaDataType`, the content masks,
...). There is no second type system: a configuration built with go-opcua can
be sent to another server with `AddConnection`, and one read from another
stack can be loaded with `pubsub.New`.

## Publish without a server

```go
values := pubsub.NewMemoryDataSource()
counter := ua.NewStringNodeID(1, "counter")

pds := pubsub.PublishedDataItems("Measurements",
    pubsub.Var("Counter", counter, ua.TypeIDUint32))
group := pubsub.WriterGroup("Group", 100, 100*time.Millisecond,
    pubsub.DataSetWriter("Writer", 1, "Measurements"))
cfg := pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{pds},
    pubsub.AttachWriterGroups(
        pubsub.UDPConnection("UDP", "opc.udp://224.0.0.22:4840", uint16(2234)), group))

ps, err := pubsub.New(cfg, pubsub.WithDataSource(values))
if err != nil { ... }
if err := ps.Start(ctx); err != nil { ... }
defer ps.Close()

_ = values.Set(counter, uint32(42)) // published with the next interval
```

`DataSource` is an interface; implement it to publish values from anywhere.
It is read on a goroutine of its own, before the publish cycle takes its lock,
one read at a time per writer group; the reads of a cycle share a deadline
(`WithDataSourceTimeout`, 10 s by default), which a group with a schedule
should keep below its PublishingInterval; a cycle that finds a read still
running waits for it first. A read that does not end in time gives the
cycle Bad fields
(BadNoData, or their SubstituteValues), counted per cycle in
`Counters.DataSourceTimeouts` and reported once by a warning until a cycle
reads in time. `Close` does not wait for a read that ignores its context.
A connection with WriterGroups and no PublisherId (nil) has the default one of the
runtime, as "the default PublisherId is used if it is not assigned by a configuration
tool" (§6.2.7.1): `ps.DefaultPublisherID(profile)`, a UInt64, or a String for the
JSON message mapping, which `pubsub.WithDefaultPublisherID` sets. It is in the
NetworkMessages, the announcements and Action messages, in `ps.Configuration()` and
in the PublisherId Property of a server; a Publisher without
`WithDefaultPublisherID` may have another one after a restart. A connection that
gets its first WriterGroup later has it from then on, also when the group is
removed. One that only subscribes has none, as a PublisherId "is only relevant for
the Publisher functionality". `ps.PublisherID(id)` returns that of a connection. "A
zero UInteger and a Null or empty String are invalid PublisherIds": the zero and the
empty String are refused, the null is not configured.

A WriterGroupId "shall be unique across all WriterGroups for a PublisherId"
(§6.2.6.1) and a DataSetWriterId "across all DataSetWriters for a PublisherId"
(§6.2.4.1): one that another group or writer of the PublisherId has is refused
(`Bad_ConfigurationError`), also of another WriterGroup or another connection, by
`Validate`, `New`, the Add methods, the Methods of a server and CloseAndUpdate. The
connections without a PublisherId share the default one. PublisherIds of another
DataType are others, as are the default ones of UADP and of the JSON message mapping.
No clause excepts redundant Publishers or a data set published over two transports.
The error names the PubSubConnection, the WriterGroup, the DataSetWriter, the id, what
else has it and the PublisherId; no id is replaced by another one.

| PublisherId of a PubSubConnection | Result |
|---|---|
| Not assigned, with WriterGroups | The default PublisherId (§6.2.7.1) |
| Not assigned, without WriterGroups | Accepted, none is needed |
| A zero UInteger, an empty String | Refused (§6.2.7.1) |
| A WriterGroupId or DataSetWriterId twice for a PublisherId | Refused (§6.2.6.1, §6.2.4.1) |
| The same ids for distinct PublisherIds | Accepted |

`KeyFrameCount` on the writer sends delta frames between key frames,
`KeepAliveTime` on the group sends keep-alive messages when nothing changes.

## Subscribe without a server

UADP carries no field names and, with RawData, no types, so a reader needs the
DataSetMetaData of the writer:

```go
md := pubsub.MetaData("Measurements",
    pubsub.Field{Name: "Counter", Type: ua.TypeIDUint32})
reader := pubsub.DataSetReader("Reader", uint16(2234), 100, 1, md)
reader.MessageReceiveTimeout = 1000 // ms: the reader goes to Error without messages

cfg := pubsub.NewConfiguration(nil,
    pubsub.AttachReaderGroups(
        pubsub.UDPConnection("UDP", "opc.udp://224.0.0.22:4840", nil),
        pubsub.ReaderGroup("Group", reader)))

ps, err := pubsub.New(cfg, pubsub.WithDataSetHandler(func(ds *pubsub.ReceivedDataSet) {
    log.Printf("#%d Counter=%v", ds.SequenceNumber, ds.Field("Counter").Value)
}))
```

The reader filters on PublisherId, WriterGroupId and DataSetWriterId, discards
duplicate and stale messages by sequence number (Part 14 §7.2.3: a number
less than a quarter of the number space ahead is newer, one less than a
quarter behind is older; older, repeated and invalid numbers, a quarter or
more away, are counted in `SequenceDiscards` and ignored), merges delta frames onto the
last key frame (`ReceivedDataSet.Fields` always holds every field, `Changed`
lists the ones the message carried) and drops messages with a different
MajorVersion. With the JSON mapping the field names travel in the message and
the metadata can also arrive as a `ua-metadata` message on the broker. A
reader takes a DataSetMetaData from the network (`ua-metadata`, or a UADP
discovery announcement) with at most 65535 fields, the most a DataSetMessage
carries, 4096 Structures, Enumerations and simple DataTypes each, 1024 namespaces
with URIs of at most 1024 bytes, and 4 MiB of DataTypes and namespaces in the
binary encoding; a larger one counts as a decode error, and an ActionMetaData with
a larger one is ignored. The DataSets of one
NetworkMessage have at most 1048576 fields that its DataSetMessages do not carry
(delta frames, and key frames with fewer fields than the DataSetMetaData); the
DataSetMessages beyond that count as decode errors and are not delivered. The
streams of a reader keep at most 1048576 fields and values of 64 MiB together
(the last DataSet of the stream heard last is always kept); beyond that those
heard least recently wait for their next key frame. JSON field names are looked
up in an index of the reader's DataSetMetaData, built once for each
DataSetMetaData, as are the indexes of its DataTypes in both mappings.

A reader keeps the sequence number of a writer until it took no message of
it for two MessageReceiveTimeouts (§7.2.3); the reader goes to Error after
one. A publisher that restarted, counting from 0 again, is then taken again
(`SequenceResyncs`); before, its messages are older and ignored. Without a
MessageReceiveTimeout the sequence numbers are kept.

The sequence numbers a publisher sends start at 0 and are incremented by one for
each message: those of the NetworkMessages of a WriterGroup, of the
DataSetMessages of a DataSetWriter in both mappings (§7.2.3) and of the discovery
announcements of a PublisherId (§7.2.4.6.3), which its connections share and which
goes on when its last connection is removed and one is added. A keep-alive
carries the number of the next DataSetMessage (§7.2.4.5.8).

A writer that is removed and added again while the runtime exists, which is what
a change of a DataSetWriter, WriterGroup, PubSubConnection or PublishedDataSet
through the PubSubConfiguration file or the Methods is, goes on with its sequence
number; so do the NetworkMessages of its group and, under the same token, their
MessageNonces. A writer is the same by the Address and PublisherId of its
connection and its DataSetWriterId, a group by these, its WriterGroupId and
SecurityGroupId. The MessageNonces go on at another Address too: the groups of a
PublisherId, WriterGroupId and SecurityGroupId share them, at the same time as
well. The numbers of the last 4096 removed components are kept, in memory.

`Start` opens the transports in the background. `Ready` waits until every
running connection has opened its transport and made its first
subscriptions (readers, discovery listener, Action requests and responses):
a message sent before may be lost, which matters for a one-shot message or a
discovery probe. It waits as long as a broker is unreachable, so bound it:

```go
if err := ps.Start(ctx); err != nil { ... }
rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
defer cancel()
if err := ps.Ready(rctx); err != nil { ... }
```

## MQTT and JSON

```go
conn := pubsub.MQTTConnection("Broker", "mqtt://broker:1883", "urn:my:publisher", pubsub.MappingJSON)
group := pubsub.JSONWriterGroup("Group", 1, time.Second, "plant/line1",
    pubsub.DataSetWriter("Writer", 1, "Measurements"))
```

`MQTTConnection(..., pubsub.MappingUADP)` sends UADP over the broker instead.
The profile of the connection sets the message mapping (Part 14 §6.2.7.2):
MessageSettings of the other mapping are refused, also on datagram profiles.
Topics are the `QueueName` of the writer (or group) and of the reader;
`SetWriterQueue` / `SetReaderQueue` also set the metadata queue, on which the
publisher sends retained `ua-metadata` messages. `WithTransportConfig` sets
broker credentials and TLS (`mqtts://`). The `RequestedDeliveryGuarantee` of
the writer or reader picks the QoS (Part 14 §7.3.4.5): BestEffort and
AtMostOnce are QoS 0, AtLeastOnce QoS 1 and ExactlyOnce QoS 2. NotSpecified is
refused for a writer group and a reader (§6.4.2.3.4, §6.4.2.6.4); for a writer
it is the guarantee of its group, which only a writer with a `QueueName` can
override (§6.4.2.5.4).

A guarantee that the broker does not have is never lowered: the WriterGroup,
DataSetWriter or DataSetReader is in the Error state with `Bad_NotSupported`
(§6.4.2.3.4, §6.4.2.5.4, §6.4.2.6.4) while the Maximum QoS of an MQTT 5.0 broker is
below the QoS it needs, or the broker granted the subscription of a reader a lower
one, also with MQTT 3.1.1. A WriterGroup with Actions needs QoS 1 for the
subscription of its queue (Table 85). The components are checked again after each
retry interval (`WithRetryInterval`) and run once a new connection has the
guarantee. With MQTT 3.1.1 a broker names no Maximum QoS for the messages it
receives. Metadata is sent with QoS 1, or 0 to a broker that has no other.

The connection speaks MQTT 3.1.1 unless asked otherwise (Part 14 §7.3.4.4,
`0:MqttVersion` of Table 201):

```go
pubsub.SetMQTTVersion(conn, pubsub.MQTTVersion5)             // or MQTTVersionBestAvailable
pubsub.SetConnectionProperty(conn, "connection-Session Expiry Interval", uint32(300))
pubsub.SetConnectionProperty(conn, "site", "berlin")          // sent as a CONNECT user property
```

`BestAvailable` tries 5.0 and falls back to 3.1.1 when the broker refuses it.
With 5.0, the Table 202 properties (`connection-ClientID`, `connection-Receive
Maximum`, `connection-Maximum Packet Size`, `connection-Session Expiry Interval`,
`connection-Request Response Information`, `connection-Request Problem
Information`) go into the CONNECT, any other connection property becomes a
user property, and `Validate` checks their values; with 3.1.1 they are ignored.
Topic aliases are never used. Each message carries its content type
(`application/opcua+uadp` or `application/json`, §7.3.4.9) and the
`UAMessageType` user property (`ua-data`, `ua-metadata`, §7.3.4.8); the
subscriber uses the content type to pick the decoder. Broker refusals (reason
codes) are reported as errors with the broker's reason string.

A JSON connection on MQTT 5.0 can send its messages gzip compressed (RFC
1952) with the content type `application/json+gzip` of §7.3.4.9.1. Part 14
defines no property to ask for it, so go-opcua has its own connection
property `JsonCompression` (`gzip` or `none`), which is not sent to the
broker:

```go
pubsub.SetJSONCompression(conn, "gzip") // data, metadata and Action messages
```

`Validate` accepts it only on MQTT connections with the JSON mapping. A
connection that runs 3.1.1 (`BestAvailable` with a broker without 5.0)
cannot say that a message is compressed and sends it uncompressed, with a
warning in the log. Subscribers decompress whatever compressed messages
they receive, whatever their own setting: by the content type on 5.0, by
the gzip header on 3.1.1 (where the broker forwards no content type; a UADP
message cannot start like one). A subscriber decompresses at most
`DefaultJSONDecompressionLimit` (16 MiB) of a message, or what
`WithJSONDecompressionLimit` sets; a larger, truncated or corrupt message
is a decode error. No other OPC UA stack compresses PubSub messages yet.

A connection that is lost is made again at once, after a DISCONNECT of the broker
or a protocol error with backoff (100 ms to 30 s). A message with more than 1024
User Properties is acknowledged and dropped. A connection that is disabled,
removed or closed unsubscribes for at most 2 s before its transport is closed. The
write deadline is the keep-alive of the client, 10 s at least; a Publish or Subscribe
over MQTT whose ctx ends before returns then. The numbers are
limits of this library.

## UDP addresses

The URL of a connection is `opc.udp://host[:port]`, with the port 4840 if it has
none (Part 14 §7.3.2.2, §7.3.2.3).

| Address of the connection | Publisher | Subscriber |
|---|---|---|
| Multicast (§7.3.2.2) | Sends to the group | Joins the group |
| Broadcast: 255.255.255.255, or the broadcast address of an IPv4 network of this host (§7.3.2.2) | Sends to it, with a NetworkInterface from its IPv4 address | Receives the port on every address |
| Unicast, `localhost` or no host (§7.3.2.3) | Sends to the Address of the WriterGroup | Receives on every address, with a NetworkInterface on its address only |
| Unicast, another host | Sends to it, or to the Address of the WriterGroup | Receives on that address |

The Address of a WriterGroup is that of its
`DatagramWriterGroupTransport2DataType` (§6.4.1.3.4), a
`NetworkAddressUrlDataType` with a URL of the transport of the connection; its
NetworkInterface is ignored. The announcements of the DataSetMetaData and the
configuration of the group go there too. A WriterGroup with an Address on a
multicast or broadcast connection is in the Error state (§7.3.2.2), and so is
one without an Address on a connection to `localhost` or without a host
(§7.3.2.3). An Address that cannot be opened is the Error of the group, which
tries again at the `WithRetryInterval`.

A connection with the unicast address of another host as the destination is an
extension, which other stacks have as well: §7.3.2.3 has `localhost` there and
the destination in the WriterGroup only.

The Topic of a `DatagramWriterGroupTransport2DataType`, "the unique name of the
data stream produced by the WriterGroup within a Message Oriented Middleware"
(§6.4.1.3.8), changes nothing in what is sent: the UDP and Ethernet mappings have no
field for it (§7.3.2, §7.3.3). It is kept, and is in the configuration and in the
DataSetWriter configuration and PubSubConnection announcements, where Subscribers
find it. The default name of the clause (PublisherId.WriterGroupId), which "can be
created", is not; nor is it checked that a Topic is unique. The Topic of a
DataSetReader is refused ([Other ExtensionObjects](#other-extensionobjects)).

The Address of a UDP connection, the URL and the NetworkInterface, is unique among
the connections of a configuration (§7.3.2.1): a second connection to the same
multicast group, broadcast address or `localhost` port is refused, also one that
a Method, a configuration file or a UAFX Connection adds. What sends to and
receives from a group is one connection (§7.3.2.2). Connections to a unicast
host, the extension, are not compared: there the Address is a destination.

## Ethernet

The Ethernet transport (Part 14 §7.3.3, profile
`http://opcfoundation.org/UA-Profile/Transport/pubsub-eth-uadp`) sends UADP
NetworkMessages directly as the payload of Ethernet II frames with EtherType
`0xB62C`, without IP and UDP headers. JSON is not defined over Ethernet.

```go
conn := pubsub.EthernetConnection("Ethernet", "opc.eth://01-00-5e-00-00-01:100.5", "eth0", uint16(2234))
```

The address is `opc.eth://<host>[:<VID>[.<PCP>]]`:

| Part | Meaning |
|------|---------|
| host | the destination MAC address, six hexadecimal groups separated by hyphens (`01-23-45-67-89-ab`): unicast, multicast or broadcast (`ff-ff-ff-ff-ff-ff`); empty for a connection that only receives. Host names and IP addresses (which the specification allows if they resolve to a MAC address) are not supported. |
| VID | VLAN identifier, 0 to 4094: frames carry an IEEE 802.1Q tag. VID 0 is a priority tag (no VLAN, only the PCP). |
| PCP | priority code point of the tag, 0 to 7 (default 0) |

- **Interface.** `NetworkInterface` of the address is required: the frames
  are sent on that interface with its MAC address as source (the kernel
  fills it in on macOS and FreeBSD).
- **Receiving.** A subscriber gets the `0xB62C` frames on the interface sent
  to its MAC address, to broadcast or, for a multicast URL, to that group,
  which it joins (`PACKET_ADD_MEMBERSHIP` on Linux, `SIOCADDMULTI` on the
  BSDs). Frames this host sends are received too, unless
  `transport.Config.MulticastLoopback` is false. The VLAN tag is not a
  receive filter (Linux removes it before raw sockets see the frame): to
  receive one VLAN only, use the VLAN interface (`eth0.100`) and a URL
  without VID.
- **Size.** A NetworkMessage is at most 1500 bytes (§7.3.3: a frame is at
  most 1522 bytes with addresses, VLAN tag, EtherType and FCS), or the MTU of
  the interface if smaller; on the BSDs a VLAN tag takes 4 bytes of it.
  Larger messages fail with `transport.ErrMessageTooLarge`. The hardware pads
  frames below the Ethernet minimum: a receiver sees zero bytes after a
  NetworkMessage of fewer than 46 bytes.
- **Privileges.** Linux uses `AF_PACKET` raw sockets and needs
  `CAP_NET_RAW` (or root): `sudo setcap cap_net_raw+ep ./app`, or
  `--cap-add NET_RAW` in a container (Docker grants it by default). macOS and
  FreeBSD use BPF devices (`/dev/bpf*`): root, or read-write access to the
  devices (the `access_bpf` group of Wireshark's ChmodBPF on macOS). Joining
  a multicast group needs root on macOS, and macOS hides the MAC address of
  an interface from processes without privileges: the transport then cannot
  filter on its own unicast address and accepts every unicast frame the
  interface delivers. Without access `Open` (or the first `Subscribe`) fails
  with an error that wraps `os.ErrPermission`.
- **Operating systems.** Linux, macOS and FreeBSD. On Windows and the other
  systems `Open` fails with `eth.ErrNotSupported`, and the server lists the
  profile in `SupportedTransportProfiles` only where it works.
- **TSN.** go-opcua does no time-scheduled sending: frames leave when the
  writer group publishes, without `SO_TXTIME`, launch times or traffic
  classes. PCP marks the frames for the switches; the queueing of the host
  is up to its configuration (for example a Linux `mqprio` or `taprio`
  qdisc).

## AMQP

```go
conn := pubsub.AMQPConnection("Broker", "amqps://broker:5671", "urn:my:publisher", pubsub.MappingUADP)
writer := pubsub.SetWriterQueue(pubsub.DataSetWriter("Writer", 1, "Measurements"),
    "/exchanges/amq.topic/plant.line1", "/queues/plant.line1.meta")
group := pubsub.WriterGroup("Group", 1, time.Second, writer)
```

The AMQP transport (Part 14 §7.3.4, Annex B.3, profiles `pubsub-amqp-uadp` and
`pubsub-amqp-json`) runs on an AMQP 1.0 client of its own (`internal/amqp`, no
dependencies): SASL ANONYMOUS, PLAIN and EXTERNAL (TLS client certificates),
TLS, idle time-outs with heartbeats, multi-frame messages, credit-based flow
control and reconnection with backoff, after which the links are attached
again and unsettled messages are sent again. After a connection that the broker
closed, that ended for a protocol error or that did not last as long as the wait,
the wait grows (100 ms to 30 s); other lost connections are made again at once. A
broker that sends transfers beyond the link credit or the session window is
disconnected, and the text of the error in a rejected outcome is at most 256 bytes
of the description.

Queue names are AMQP addresses: the publisher sends to the target address
`QueueName` (`MetaDataQueueName` for metadata), the subscriber receives from
the source address of its reader. Wildcards do not exist in AMQP; how an
address is resolved depends on the broker:

| Broker | Send to | Receive from |
|--------|---------|--------------|
| RabbitMQ 4 (native AMQP 1.0) | `/queues/<queue>`, or `/exchanges/<exchange>/<routing-key>` (e.g. `/exchanges/amq.topic/plant.line1`) | `/queues/<queue>`; the queue must exist and, for an exchange, be bound to it |
| ActiveMQ Artemis | a plain address (`plant/line1`), created on first use | the same address |

For Artemis the routing type of an auto-created address follows the broker
configuration, or the capabilities set with the connection properties
`target-capabilities` and `source-capabilities` (`queue` for anycast, `topic`
for multicast).

Each message has one data section with the NetworkMessage and the properties
of Table B.1: a random UUID as `message-id`, the `subject` `ua-data` or
`ua-metadata` and the `content-type` `application/opcua+uadp` or
`application/json`. The WriterGroupProperties and DataSetWriterProperties
named in Table B.2 (`message-to`, `message-reply-to`, `message-correlation-id`,
`message-group-id`, `message-user-id`, `message-content-encoding`,
`message-absolute-expiry-time`, `message-creation-time`, ...) set the
corresponding message properties; other properties are sent as
application-properties. Received messages may carry their bytes in data
sections or, leniently, in an amqp-value or amqp-sequence.

Delivery guarantees (B.3.5): BestEffort and AtMostOnce send pre-settled
messages (fire and forget; Send fails while the connection is down);
AtLeastOnce sends unsettled messages, and the publisher waits for the broker
to accept each one (after a reconnect a message can arrive twice);
ExactlyOnce is not supported: a WriterGroup, DataSetWriter or DataSetReader with
it is in the Error state (§6.4.2.3.4, §6.4.2.5.4, §6.4.2.6.4). Metadata is sent
at least once.
AMQP has no retained messages: send the metadata to a queue (as above) so
that a subscriber that starts later finds it, or set `MetaDataUpdateTime`.

Connection settings come from `WithTransportConfig` (credentials, TLS, the
container-id as `ClientID`) and from the connection properties (B.3.4):
`connection-hostname` (RabbitMQ virtual hosts: `vhost:<name>`),
`connection-max-frame-size`, `connection-idle-time-out` (milliseconds) and
`link-max-message-size` set those AMQP fields, other `connection-*`,
`session-*` and `link-*` names become properties of the open, begin and attach
frames, and `container-id`, `username`, `password`, `sasl-mechanism`,
`credit` and `idle-timeout` (seconds) are honoured as well.

The AMQP transport is tested with the in-process test broker
(`internal/testutil/amqpbroker`) and, in the interop suite
(`TestPubSubAMQP_RabbitMQ`, `TestPubSubAMQP_Artemis`), through RabbitMQ 4 and
ActiveMQ Artemis.

## In the server

`server.WithPubSub(cfg, opts...)` runs a PubSub runtime inside the server:

- `PublishedDataItems` read the variables of the address space (AttributeId,
  IndexRange, SubstituteValue for Bad values),
- `PublishedEvents` publish the events the server emits,
- readers with `TargetVariables` write the received fields to variables
  (WriteIndexRange, OverrideValueHandling), and `SubscribedDataSetMirror`
  creates variables for them and deletes those of fields that another
  DataSetMetaData, or a DataSet after more than 65535 of them, does not have
  (a limit of this library),
- the configuration appears below `Objects/Server/PublishSubscribe`, and
  clients can change it with AddConnection, AddWriterGroup,
  AddPublishedDataItems, AddDataSetWriter, AddReaderGroup, AddDataSetReader,
  the Remove methods and Enable / Disable on every Status object.
  They need the Role ConfigureAdmin, by the RolePermissions the
  standard NodeSet gives AddConnection and the server gives every other
  configuration method, and the AccessController to allow the call;
  `server.WithPubSubAuthorizer` may refuse more. Give Clients the Role with
  `server.WithRoleMapper` or `server.WithRoleManagement`. An argument that is not the Structure its Method
  declares is `Bad_InvalidArgument` with `Bad_TypeMismatch` in the
  inputArgumentResults; RemovePublishedDataSet, RemoveDataSetWriter and
  RemoveDataSetReader answer `Bad_NodeIdUnknown` for an unknown NodeId and
  `Bad_NodeIdInvalid` for the NodeId of something else.
- whatever the authorizer, a session that configures a reader (AddConnection,
  AddReaderGroup, AddDataSetReader, CloseAndUpdate of the configuration file)
  must be allowed to write each of its `TargetVariables`: `CheckWrite` of the
  AccessController and the CurrentWrite bit of AccessLevel / UserAccessLevel
  for the Value, the permission of the Attribute (Part 3 §8.55,
  `AttributeAccessController`, else `CheckWrite`) and the WriteMask /
  UserWriteMask bit for any other Attribute (`Bad_UserAccessDenied`,
  `Bad_NotWritable`). A session that adds published variables must be allowed
  to read the Attribute of each (`CheckRead`, or the permission of it; the
  AddResults of AddPublishedDataItems, the call result of the template). An
  ElementAdd or ElementModify of a PublishedDataSet in the configuration file
  needs the rights to what it publishes, else the result of the element is
  `Bad_UserAccessDenied` ("The user has not the rights to access the element",
  Part 14 §9.1.3.7.6): to read each published variable, to receive the events
  of the EventNotifier and of every EventType the filter lets through (an
  OfType, also within an And, narrows them), the RolePermissions of the audit
  EventTypes whichever the AccessController, and to call the Methods of a
  `PublishedActionMethod`. The SourceNodes of later events are not known then
  and are not checked. An event that the server reports as an audit event
  (`Server.ReportAuditEvent`) is published only by a PublishedEvents whose
  filter lets the AuditEventType or a subtype through, whatever its own
  EventType. A DataSetWriter that a client adds (also with
  AddDataSetWriter, AddWriterGroup or AddConnection) or modifies needs the same
  rights to its PublishedDataSet, whoever configured that, as it gives the
  messages, or the Actions it takes, to those its group reaches ("The Session
  user does not have rights to create the DataSetWriter", §9.1.6.4). So does an
  ElementModify that changes whom an element reaches, for all that it has:
  SecurityMode, SecurityGroupId, SecurityKeyServices, TransportSettings or
  GroupProperties of a WriterGroup or ReaderGroup, TransportProfileUri, Address,
  TransportSettings or ConnectionProperties of a connection; for readers these
  are the rights to their TargetVariables. Other changes, an ElementRemove,
  Enable and Disable need none of them. The AccessRestrictions of the nodes apply to the channel
  of the client (`Bad_SecurityModeInsufficient`, Part 3 §8.56). A node that does
  not exist yet is checked with the DefaultRolePermissions and
  DefaultAccessRestrictions of its namespace; the permissions it gets of its own
  later are not known. A configuration
  made with the Go API is the operator's and is not checked. The configuration
  Methods refuse a call without a Session, such as that of a
  `PublishedActionMethod` (`Bad_UserAccessDenied`).
- the rights of a client are those it has when it configures. The configuration
  is the server's then: what it publishes and writes does not change with the
  Roles of that client or the end of its session. Remove or disable a component
  to stop it.
- so it is for `PublishedEvents`: the events of a SourceNode or an EventType that
  is added later, or that gets RolePermissions or AccessRestrictions later, are
  published as the filter selects them. Nothing in OPC 10000-14 names an identity
  that the events could be checked for. ReceiveEvents is a permission of "a
  Client" (OPC 10000-3 §8.55), AccessRestrictions are about its SecureChannel
  (§8.56), and neither the runtime nor the Subscribers have a Session; "for a
  group of applications that use a shared SymmetricKey, all of the applications
  in the group have the same rights" (OPC 10000-2 §4.5.3.2), and "The Permissions
  on a SecurityGroup Object" decide who they are (OPC 10000-14 §5.4.5.2).
  PublishedEventsDataType (§6.2.3.8.4) has no field for the user who configured
  it, and the configuration, which is persisted (§9.1.2), is the latest whoever
  wrote its parts. A filter with an OfType of few EventTypes, a WriterGroup with
  a SecurityGroup of its own, and a review of the PublishedEvents when EventTypes
  or the rights to them change are what limits them.
- the Method of a `PublishedActionMethod` is called without a session: its
  Executable and UserExecutable Attributes (Part 3 §5.7) and the Guards, which
  get no session, decide about each request. The AccessController does not; who
  may send requests is a matter of the security of the writer group.
- the runtime writes the Value of a target without a session: the AccessLevel of
  the Variable decides (CurrentWrite), and the value must be of its DataType. The
  Guards and the `ValueWriter` of the Variable are not asked, nor are the
  AccessController, RolePermissions and AccessRestrictions, which were checked for
  the session that configured the reader. Do not make a Variable a target that only
  its `ValueWriter` or a Guard protects.
- the runtime writes a target Attribute other than the Value only where the
  node's WriteMask allows it and with a value of its DataType, as the Write
  service does.
- `ConnectionProperties`, `GroupProperties`, `DataSetWriterProperties` and
  `DataSetReaderProperties` show a property whose name contains `password` or
  `secret` with a null value (the MQTT and AMQP broker password); the runtime
  keeps the real value. The PubSubConfiguration file has the full
  configuration, and is read and written on an encrypted channel only
  ([below](#the-pubsubconfiguration-file)). The other way round, a Method with such a
  property and a value is `Bad_SecurityModeInsufficient` on a channel that is not
  encrypted, and the client functions of this module do not send it there
  ([inline credentials](security.md#inline-credentials)).

By default the configuration lives in memory: what clients change with these
Methods or the PubSubConfiguration file is gone after a restart. Such a server is
explicitly non-persistent: it does not meet "The latest configuration shall be
persisted by the OPC UA Server and shall be available after a restart" (Part 14
§9.1.2), and a restart does not know its versions
([LIMITATIONS.md](../LIMITATIONS.md)).
`server.WithPubSubStore` with `server/pubsubstore` persists it (Part 14
§9.1.2): the initial configuration before anything communicates, then every change,
one atomic write each, restored when the server starts
([server-guide.md](server-guide.md#pubsub-configuration-persistence)).
`server.SetPubSubConfigurationHook` sees every change, in its transaction, for
an application that stores it itself. A hook that does not know whether its
store has the change calls `PubSubChange.Unsettled`: the WriterGroups of the
change do not publish until the store is known to have it, so that a restart
does not go back behind a GroupVersion that was published. One that changes the
configuration in several calls and stores it at the end holds the WriterGroups of
its changes meanwhile (`server.HoldPubSubConfiguration`). The DataSetReaders that a
change adds, or puts in place of one it changes, wait with them: they are
PreOperational and deliver nothing until the change stands, so that one that the
hook, the store or the Security Key Service refuses has no effect on their targets.
The WriterGroups held back execute no Action requests either.

An element of CloseAndUpdate, or of `UpdatePubSubConfiguration`, with a WriterGroup whose GroupVersion
is lower than that of the group with its name or WriterGroupId is
`Bad_ConfigurationError` in its reference result (OPC 10000-14 §6.3.1.1.2, OPC
10000-4 §7.43); 0 leaves the version to the server.

`(*Server).PubSub()` returns the runtime; `PubSubNodeID` and
`PubSubComponentID` map between components and their nodes. See
`examples/pubsub/server`.

## Diagnostics

`(*PubSub).Diagnostics(id)` returns the diagnostics object of a component (Part
14 §9.1.11): the counters with their value, `Active`, `Classification`,
`DiagnosticsLevel` and `TimeFirstChange`, `TotalInformation`, `TotalError`,
`SubError` and the LiveValues. `ResetDiagnostics(id)` is the Reset method,
`SetDiagnosticsLevel(id, level)` and `pubsub.WithDiagnosticsLevel` set the
level (default Basic). In a server they appear as the `Diagnostics` object of
`PublishSubscribe` (i=17409, PubSubDiagnosticsRootType) and of every
connection, group, writer and reader, added and removed with them. The
DiagnosticsLevel is read-only in the address space.

| Object | Counters (besides the state counters) | LiveValues |
|--------|----------------------------------------|------------|
| PublishSubscribe | | Configured / Operational DataSetWriters and DataSetReaders |
| Connection | | ResolvedAddress |
| WriterGroup | SentNetworkMessages, FailedTransmissions, EncryptionErrors (Advanced) | Configured / Operational DataSetWriters, SecurityTokenID, TimeToNextTokenID (Info) |
| ReaderGroup | ReceivedNetworkMessages, ReceivedInvalidNetworkMessages (Advanced), DecryptionErrors (Advanced) | Configured / Operational DataSetReaders |
| DataSetWriter | FailedDataSetMessages | MessageSequenceNumber, StatusCode, MajorVersion, MinorVersion (Info) |
| DataSetReader | FailedDataSetMessages, DecryptionErrors (Advanced) | MessageSequenceNumber, StatusCode, MajorVersion, MinorVersion, SecurityTokenID, TimeToNextTokenID (Info) |

Every object counts its state transitions by cause: StateError,
StateOperationalByMethod / ByParent / FromError, StatePausedByParent and
StateDisabledByMethod (Start and the end of the runtime count as caused by
the parent of PublishSubscribe). Counters and LiveValues above the
DiagnosticsLevel of their object do not count and read Bad_OutOfService; a
counter starts again at 0 when it becomes active. A NetworkMessage that cannot
be decoded counts for the reader groups whose readers its header matched (all
of the connection when the header itself is broken): as DecryptionErrors when
the message security failed (also for the secured readers), else as
ReceivedInvalidNetworkMessages. The `Counters` of `Status` stay cumulative and
are not reset.

An application callback (a DataSetHandler, TargetWriter, event handler,
DataSource, KeySource, transport or option hook) that panics is recovered and
counted in `Counters.Panics`. One that ends its goroutine (`runtime.Goexit`) is
counted in `Counters.CallbackExits`: the connection or writer group whose
goroutine it ended goes to Error with `pubsub.ErrCallbackExited` and starts
again after its RetryInterval, with a new transport; the callbacks queued after
it still run. A DataSetHandler runs on the delivery lane of its reader: one
that ends that goroutine skips the other handlers of its DataSet, and the lane
goes on with the next DataSet; the connection keeps running. A TargetWriter
and a DataSource run on goroutines of their own as well: one that ends its
goroutine fails the writes of its call, or gives its cycle Bad fields.

The DataSetHandlers of a reader run on a goroutine of the reader, in the order
of its DataSets, those of different readers concurrently. At most 256 DataSets,
an estimated 16 MiB in memory with values of any type, wait for them; beyond, the oldest are dropped, counted in
`Counters.DataSetsDropped` and reported once by a warning until the reader
caught up; the next DataSet delivered carries their number in
`ReceivedDataSet.Gap`, which tells a reader of events how many it lost before
this one. Reception (decoding, security, sequence numbers, delta frames) does
not wait for them.

The TargetWriter (and MirrorWriter) of a reader is called on its write lane, a
goroutine of the reader, in the order of its DataSets, one call at a time; the
calls of different readers run concurrently. A call has a deadline
(`WithTargetWriteTimeout`, 10 s by default): the writes it reports failed after
it are `pubsub.ErrTargetWriteTimeout`, and the next writes of the reader wait
for it rather than overtake it. When 64 calls of a reader wait, or calls with
DataSets of an estimated 16 MiB, the next fail with
`pubsub.ErrTargetWritesBehind`, except the override values of a reader
that stops; those that wait when the runtime closes fail with
`context.Canceled`, and the call that runs then gets a context that ended. A
TargetWriter that panics or ends its goroutine fails the writes of its call
(`Counters.Panics`, `CallbackExits`). No write is dropped without a count in
`Counters.TargetWriteErrors` and the LastError of the reader. A call that
never returns holds up the writes of its reader.

`Close` waits for the goroutines of the runtime at most `WithCloseTimeout`
(10 s by default). Those that application code holds up longer (a callback,
the SecurityObserver or a transport that does not return) outlive it, and
`Close` returns `pubsub.ErrCloseTimeout`; they end when that code returns.
Called from a callback of the runtime, `Close` returns `ErrCloseTimeout`
instead of deadlocking. A later call waits for the first and returns its
result.

### Security observations

`pubsub.WithSecurityObserver(o, pubsub.SecurityObserverOptions{...})` reports
typed security events of the runtime through a bounded queue (`QueueSize`, 1024;
what does not fit is counted by `PubSub.SecurityEventsDropped`). The receive path
only counts: a message the runtime drops, or an ActionRequest it refuses, adds one
to a counter of its kind, `DropReason` and `SecurityKeys` (the connection and
reader, the PublisherId, WriterGroupId and DataSetWriterId the message claims, the
SecurityGroupId); every `FlushInterval` (10 s) and at Close one
`SecurityMessagesDropped` or `SecurityActionRefused` event per key carries `Count`
and `Since`, and keys beyond `MaxKeys` in an interval are counted under
`DropUnkeyed`. Admitted ActionRequests (`SecurityActionAdmitted`) and the
GetSecurityKeys calls of pubsub/sks (`SecurityKeysReceived`, `SecurityKeysRefused`;
a KeySource with `Config.ReportTo`, which the Puller sets) are reported as they
happen. No event carries key material. With an observer, Close stops the goroutine
that reports. Without one nothing is counted and the receive path allocates nothing
more. See [OBSERVABILITY.md](../OBSERVABILITY.md#security-events).

## Configure a remote server

```go
r := remote.New(client)
connID, err := r.AddConnection(ctx, pubsub.UDPConnection("UDP", "opc.udp://224.0.0.22:4840", uint16(7)))
pds, err := r.AddPublishedDataItems(ctx, "DataSet", aliases, flags, variables) // DataSet node, version, per-field results
wgID, err := r.AddWriterGroup(ctx, connID, pubsub.WriterGroup("Group", 1, time.Second))
_, err = r.AddDataSetWriter(ctx, wgID, pubsub.DataSetWriter("Writer", 1, "DataSet"))
err = r.Enable(ctx, connID)
```

The helpers find the methods by browse name and work with go-opcua and
open62541 servers.

### The PubSubConfiguration file

The server also has the PubSubConfiguration object
(`PublishSubscribe.PubSubConfiguration`, Part 14 §9.1.3.7): a FileType whose
content is the configuration as a UABinaryFileDataType with a
PubSubConfiguration2DataType Body. It is how a client adds elements the
methods above do not cover, such as PublishedActions:

```go
ids, err := r.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1) // ids 0x8000-0xFFFF for this session
res, err := r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{
	PublishedDataSets: []*ua.PublishedDataSetDataType{action},
	Connections:       []*ua.PubSubConnectionDataType{conn}, // with its group and writer
}, []*ua.PubSubConfigurationRefDataType{
	remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferencePubDataset, 0, 0, 0),
	remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferenceConnection, 0, 0, 0),
	remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferenceWriterGroup, 0, 0, 0),
	remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferenceWriter, 0, 0, 0),
}, true) // RequireCompleteUpdate
cfg, err := r.ReadConfiguration(ctx)
```

- `ReadConfiguration` maps the NamespaceIndexes of the file, which are those of its
  Namespaces (Part 5 §12.31), to the NamespaceArray of the server; an index without
  a namespace is an error.
- **Open** accepts Read (0x01), Read + Write (0x03) and Write +
  EraseExisting (0x06). Readers share the file and see the configuration at
  Open; a writer is exclusive (Bad_NotWritable / Bad_NotReadable otherwise).
  Handles belong to their session and end with it. Close discards what was
  written.
- Open in each mode, Read, Write and CloseAndUpdate need an **encrypted channel**
  ([what that is](security.md#encrypted-channels)): `Bad_SecurityModeInsufficient`
  otherwise, with no option to allow it. The file has the properties of the
  components as they are, the password of a broker among them, so that what is
  read can be written back; they "may contain information that should not be
  visible outside the configuration tools and PubSub applications" (§6.2.2). The
  requirement is the security policy of this library: §9.1.3.7.1 defines the
  access through FileType and has none. It is checked in each call, so that a
  handle of an encrypted channel is of no use on another. Close, GetPosition,
  SetPosition and ReserveIds have no secrets and go without it. The
  RolePermissions of the Methods and `server.WithPubSubAuthorizer` apply as well.
  Credentials are better not in the file at all ([below](#credentials-of-a-broker)).
- **CloseAndUpdate** applies the referenced elements of the file:
  removals first, then parents before children. ElementAdd adds the element
  without its children (they need their own references), assigns a name, a
  WriterGroupId / DataSetWriterId and the default PublisherId when the file
  leaves them empty. ElementMatch finds a connection or group by the
  parameters of §9.1.3.7.2 to add children to it. ElementModify replaces the
  parameters of the element of that name and keeps its children.
  ElementRemove removes it with its children (and a published data set with
  its writers). Each element gets a result (Bad_BrowseNameDuplicated,
  Bad_NoMatch, Bad_NotFound for a missing parent, Bad_InvalidArgument,
  Bad_ConfigurationError when the result would not be valid, or for an id that
  another Session has reserved). With
  RequireCompleteUpdate nothing is applied unless all are. The runtime then
  changes only the components that differ: the others keep running.
  CloseAndUpdate runs in one transaction with the Methods that change the
  configuration (AddConnection, AddWriterGroup, RemoveGroup, Enable,
  Disable and the others of §9.1.3) and with
  `Server.ChangePubSubConfiguration`, so a change one of them makes while
  the update runs is applied after it and is not lost: the update leaves
  the elements it does not reference alone (§9.1.3.7.6). Go code that
  changes the runtime of a server directly while clients may call
  CloseAndUpdate uses `Server.ChangePubSubConfiguration`: calls on
  `Server.PubSub()` itself are outside the transaction. ReserveIds
  (§9.1.3.7.5) and `Server.ReservePubSubIDs` run in it too, so they never
  reserve an id that an update is assigning.
  ConfigurationValues name the added and matched elements with their
  PublisherId, WriterGroupId or DataSetWriterId, ConfigurationObjects are
  their nodes.
- **ReserveIds** returns WriterGroupIds and DataSetWriterIds that neither the
  configuration nor another reservation uses (at most 1024 per session),
  and the default PublisherId of the server (§9.1.3.2, §6.2.7.1), which the
  DefaultDatagramPublisherId Property has: a UInt64, as a String for the JSON
  message mapping. It is that of a connection only if it has WriterGroups and none
  of its own. Its first 6 bytes are the MAC
  address of a network interface and the others the port of the server, as §6.2.7.1
  recommends; without a globally unique MAC address, as in a container, or without
  a fixed port it is derived from the ApplicationUri.
  `pubsub.WithDefaultPublisherID` sets it. "The reserved IDs can only be used for
  configuration modifications through the same Session" (§9.1.3.7.5): a new id that
  another Session has reserved is `Bad_ConfigurationError` in CloseAndUpdate and in
  AddConnection, AddWriterGroup and AddDataSetWriter; no clause names a StatusCode.
  A reservation ends when the id is used in the configuration or the Session is closed.
- `server.WithPubSubAuthorizer` gets the method names (Open, Read, Write,
  CloseAndUpdate, ReserveIds, ...), but is not asked for Close: a session can
  release its handle when its rights are gone.

SecurityKeyServices of the file need an ApplicationUri, the ApplicationType
SERVER or CLIENT and the SecurityMode SignAndEncrypt (§6.2.5.4 Table 40):
else an added or modified group or DataSetReader is Bad_ConfigurationError,
and so is CloseAndUpdate for the DefaultSecurityKeyServices. Those the
configuration has already are not refused, and
`Server.UpdatePubSubConfiguration` does not check them.

The DefaultSecurityKeyServices of the file replace those of the server unless
they are null or empty; the ConfigurationProperties are merged by key, a null
value deletes one (§9.1.3.7.6). Both are in the file, the Properties of
PublishSubscribe and the store of `server.WithPubSubStore`. They are applied
unless RequireCompleteUpdate is TRUE and a reference failed; a
ConfigurationProperty with the name of a credential is not in the file and its
value is null in the address space (a file that was read and is written back
keeps it). `server.WithPubSubDefaultSecurityKeyServices` and
`server.WithPubSubConfigurationProperties` set the initial ones, those of an
empty store. The DefaultSecurityKeyServices are the SecurityKeyServices of the
groups and DataSetReaders that have none (§6.2.12.4), for the caller check of
SetSecurityKeys (§9.1.3.3) and, with
`sks.PullerOptions.DefaultSecurityKeyServices`
(`Server.PubSubDefaultSecurityKeyServices`), for the pull.

#### SecurityGroups and push targets

On a server with `EnableSecurityKeyService` the file has its SecurityGroups
(§6.2.12.2), without keys, and with `SKSKeyPusher` its PubSubKeyPushTargets
(§6.2.12.3, §8.6.2), without identities, and CloseAndUpdate changes them;
without, the references are Bad_NotSupported:

```go
res, err := r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{
	SecurityGroups:       []*ua.SecurityGroupDataType{group},
	PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{target}, // lists the group in SecurityGroups
}, []*ua.PubSubConfigurationRefDataType{
	remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferenceSecurityGroup, 0, 0, 0),
	remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferencePushTarget, 0, 0, 0),
}, true)
```

`SecurityKeyService.Close` detaches the server from both: the references are
Bad_NotSupported again, as the Methods that change SecurityGroups, push targets or
their folders are (OPC 10000-4 §5.12.2.4), and the file and its
ConfigurationVersion stay as they are. GetSecurityKeys, GetSecurityGroup,
InvalidateKeys, ForceKeyRotation and TriggerKeyUpdate go on.

- **Names.** The key of a SecurityGroup is its Name, or its SecurityGroupId
  where the Name is empty (both, different: Bad_InvalidArgument), that of a
  push target its ApplicationUri. ElementAdd without a name makes one for a
  SecurityGroup. The ConfigurationValues name the added elements, with a null
  Identifier (§9.1.3.7.4). ElementMatch is Bad_InvalidArgument: §9.1.3.7.2
  has no parameters for it.
- **Parameters.** A SecurityGroup gets the defaults and limits of
  AddSecurityGroup (§8.5.2), a push target those of AddPushTarget (§8.7.2).
  Folders that do not exist are made, at most 32 deep, and stay. A push
  target that lists a SecurityGroup the SKS has not (after the operations on
  SecurityGroups, which come first) is Bad_ConfigurationError.
  RolePermissions without a RoleId and properties without a key are
  Bad_InvalidArgument.
- **RolePermissions** of a SecurityGroup control "the access to the security
  keys for the SecurityGroup through the Method GetSecurityKeys" (§8.4.1): a
  caller without a role that has the Call Permission in them gets
  Bad_UserAccessDenied (§8.3.2), also one the Authorizer of the KeyService
  allows. They allow nothing the Authorizer does not; a SecurityGroup without
  any is the Authorizer's alone. They do not restrict the other Methods, the
  push targets and the `KeySource` of the process, they are not the
  RolePermissions Attribute of the SecurityGroup Object, and a caller that
  lost the access keeps the keys it has fetched, until InvalidateKeys.
- **GroupProperties and PushTargetProperties** are kept and have no meaning to
  the SKS. One with the name of a credential is not in the file; it stays when
  the element is modified without the key, and a null value deletes it (library
  interpretation, after §9.1.3.7.6 on the ConfigurationProperties).
- **ElementModify.** Another SecurityPolicyUri or KeyLifetime invalidates all
  keys of the SecurityGroup (§6.2.12.2), as InvalidateKeys does, and the new
  ones are pushed (§8.4.2); a modification of neither keeps them. A push
  target is connected to the SecurityGroups listed and no others; one with
  other parameters is replaced (§8.6.1). All its SecurityGroups are pushed
  (§8.6.2).
- **Authorization.** CloseAndUpdate "may require different user credentials"
  per element (§9.1.3.7.2): each needs what the Methods that make the change
  need, next to what CloseAndUpdate needs. That is the channel (Sign at
  least, or Bad_SecurityModeInsufficient), the Authorizer of the KeyService
  and, for the Method and its Object, the AccessController, the RolePermissions, the
  AccessRestrictions and the Guards. The Object is the folder of the SecurityGroup or
  push target, the last of its path that exists for a new one, or the SecurityGroup or
  push target itself for InvalidateKeys, ConnectSecurityGroups and
  DisconnectSecurityGroups:

  | Element | Operations |
  |---|---|
  | SecurityGroup, Add | `OpAddSecurityGroup`, and `OpConfigureSecurityGroupFolders` for a new folder |
  | SecurityGroup, Modify | `OpRemoveSecurityGroup` and those of Add, and `OpInvalidateKeys` where the keys are invalidated |
  | SecurityGroup, Remove | `OpRemoveSecurityGroup` |
  | PubSubKeyPushTarget | `OpConfigurePushTargets`, `OpConnectSecurityGroup` for every SecurityGroup listed and `OpDisconnectSecurityGroup` for every other it was connected to |

- **One operation.** The update is checked first, without a change: the
  versions it needs, those to undo it included, and what it does to the SKS
  (`security.KeyService.CheckUpdate`). It then changes the runtime, whose
  WriterGroups of the change do not publish meanwhile, the stores, and last the
  SKS, in one change of the KeyService (`security.KeyService.UpdateConfiguration`);
  only then there is a new ConfigurationVersion. When the SKS does not store it,
  the runtime, the hook (as a Revert) and the store have the original
  configuration and ConfigurationVersion again, and the Method fails
  (Bad_InternalError). A store that cannot be written back is reconciled in the
  background, and the WriterGroups of the change do not publish before; the store
  of the SKS is too (`security.KeyService.SettleUpdate`).
  `PubSubConfigurationUpdate.Revert` undoes both, or
  nothing when one changed meanwhile (`server.ErrPubSubChanged`); a
  SecurityGroup whose removal is undone has new keys, as after InvalidateKeys.
  The functions of `KeyService.OnChange` and `KeyPusher.OnChange` run in the
  PubSub transaction then: they do not change the PubSub configuration of the
  server.

The ConfigurationVersion, a VersionTime (OPC 10000-4 §7.43), is the time of the
last change, in the file and as the Property of PublishSubscribe (§9.1.3.2,
§9.1.3.7.1, §9.1.3.7.6). Each change in the PubSub transaction gives it a new,
greater value: the Methods of §9.1.3, a CloseAndUpdate that applied changes,
`UpdatePubSubConfiguration`, `Revert` and `ChangePubSubConfiguration`. "The
ConfigurationVersion reflects the time of the last change" of the
PubSubConfiguration2DataType, which has the SecurityGroups and push targets
(§6.2.12.1, §6.2.12.4), so these update it too:

| Change | ConfigurationVersion |
|---|---|
| AddSecurityGroup, RemoveSecurityGroup, RemoveSecurityGroupFolder, AddPushTarget, RemovePushTarget, RemovePushTargetFolder, ConnectSecurityGroups, DisconnectSecurityGroups | When the Method returns. Without one that is left the Method changes nothing (`Bad_ConfigurationError`). If the store of the PubSub configuration cannot be written the change stands, and the version follows when it can. What changes nothing that the file has (a folder, the keys) has none |
| On the runtime directly (`Server.PubSub()`), the `KeyService` or the `KeyPusher`, once the server has started | Soon after the change, which several may share. With `WithPubSubStore` it is stored first, again and again if that fails. Without one that is left the change keeps the last one until a restart, as it is made already |

The one of a file that is written is ignored (§9.1.3.7.6).

With `server.WithPubSubStore` the version is in the same write as the configuration
it is of, and shown when that is stored ("the value shall be either loaded from
persisted configuration or time synchronization shall be available", §7.43). What
changes before `Server.Start`, as the components a `PubSubComponentOwner` (UAFX)
restores, has no version of its own: `Start` compares the whole configuration, the SecurityGroups and push targets
included, with the one the stored version is of (a digest, in which the order of
components is left out). The same one keeps its exact version, so an
ordinary restart shows what it showed before; another one, without the components
that have NotPersisted TRUE for example, has a greater version, stored before it is
shown. Without a store the server starts with the current time, and the clock has
to be right (time synchronization, §7.43): one that was set back shows a lower
version after a restart.

The versions end with the UInt32, and "the new value shall be greater than the
previous value" (§7.43): none is wrapped, reset or given out twice. The last 65536 are
kept for changes that bring an earlier configuration back (`Revert`,
`UndoPubSubConfiguration`, the roll back of EstablishConnections). Any other change
fails at the last one before them, before anything is changed, with
`Bad_ConfigurationError` (`server.ErrPubSubVersionExhausted`), also one whose undo would need a
version that is not there. A caller with several changes asks
`Server.CheckPubSubConfigurationChange` first, as EstablishConnections and
CloseConnections do. Reads and what communicates go on. Only a clock or a stored
version far in the future gets there: the UInt32 lasts until 2136.

Not supported: SubscribedDataSets references (Bad_NotSupported).

## Security

A secured group has a `SecurityMode` (Sign or SignAndEncrypt) and a
`SecurityGroupId` (`pubsub.Secure(group, mode, id)`); the runtime takes the keys
of that SecurityGroup from a `security.KeySource`:

| Source | Use |
|--------|-----|
| `security.NewKeyRing(id, policy)` + `SetKeys` | static keys, or keys pushed with SetSecurityKeys |
| `security.KeyService.KeySource(id)` | the SKS runs in the same process |
| `sks.NewKeySource(ctx, sks.Config{...})` | pull keys from a remote SKS and refresh them before they rotate |
| `sks.NewPuller(rt, sks.PullerOptions{...})` | pull the keys of every secured group whose SecurityKeyServices name an SKS |

Pass it with `pubsub.WithKeySource(id, ks)` or `pubsub.WithKeySourceLookup`.
`sks.KeySource` calls GetSecurityKeys with StartingTokenId 0 "at a period of half
the KeyLifetime" (Part 14 §8.3.2), also for Subscribers, and right after a key
change that leaves it at most one future key; a failed call is tried again with
backoff (`MinRetry` to `MaxRetry`). Two calls are at least `MinRetry` apart,
whatever KeyLifetime the SKS gives; with one below two times `MinRetry` (1 s by
default), set it.
A secured writer group sends nothing until it has keys; a reader requires at
least the security mode of its group and rejects messages with unknown tokens,
bad signatures or weaker security.

The MessageNonce of a secured UADP message ends with a UInt32 sequence number
that the publisher resets to 1 for every new SecurityTokenId (Part 14
§7.2.4.4.3.2 Table 156). go-opcua counts per writer group and token (the
DataSetMessages, discovery announcements and Action responses of a group
share the counter; a Requestor has one per SecurityGroup for its requests), and
sends the messages a receiver checks together in the order of their numbers. A
token that is used again (a key list that arrives late) is not counted from 1
but goes on. A receiver keeps the last number it
processed per publisher (for an ActionRequest the RequestorId, or without one
the CorrelationData), WriterGroupId, token and the keys of the token, separately for DataSetMessages,
ActionRequests and ActionResponses, and ignores a message - a chunk too - whose
number is not newer by the rule of §7.2.3, before it is reassembled,
delivered or executed. A repeated or replayed copy of a secured message is
so ignored even when its DataSetMessage sequence number would be taken, and
an ActionRequest is not executed again after the Responder forgot the ended
exchange. The connection counter `NonceSequenceDiscards` counts these
messages; ignored ActionRequests count in `ActionRequestsRejected` as well.
The records of a token are dropped when the token leaves the KeySource the
SecurityGroup has. A connection keeps 4096 records for each of the three kinds of
messages of a SecurityGroup, and 16384 for its ActionRequests without RequestorId,
one each. When they are full, the messages of a sender without a record are ignored
until a record is dropped (that of a silent publisher after two
MessageReceiveTimeouts, the others with their token): no record is given up for
them, as copies of the messages of its sender would be taken again. This is a limit
of this library: let Requestors send their RequestorId, as `CallAction` does, and
set a MessageReceiveTimeout where publishers come and go. Discovery messages are not
checked.

The header of a message does not name its SecurityGroup. Where the filters of several
secured readers (or Action writers, or calls) match it, the keys of each of their
SecurityGroups are tried, and those whose SecurityGroup verified it take it. RawData is
decoded with the DataSetMetaData of a reader that takes the message: of a secured one,
if there is one, as anybody can send the DataSetMetaData of the others; of these the
one with the most specific filter.

For DataSetMessages the record of a publisher is discarded like the
sequence numbers of a reader: after two MessageReceiveTimeouts of its
readers without a message taken from the publisher, under any token (kept
without a MessageReceiveTimeout): a publisher that goes on under the next key
keeps the record of the one before. A
publisher that restarts and keeps using the same token, counting from 1
again, is ignored until then; a copy of an earlier message under that token
is taken again after such a silence, as the reader's sequence numbers are
discarded as well. `pubsub.WithNonceSequencePerToken(true)` keeps the
records as long as the token is held: copies stay ignored, and a restarted
publisher on the same token is ignored until it uses the next token (an SKS
hands out the next one at the KeyLifetime; with static keys, give it a new
token). The records of ActionRequests and ActionResponses are always kept
per token, so a Requestor or Responder restarted on the same token is
ignored until the next token; those of ActionRequests also when the connection
is removed and one with its PublisherId is added (a changed configuration; of
the 256 connections removed last): the records of those that had its address or
its name, else of all of them. Connections that exist at the same time have
records of their own, so that a Requestor may number its requests to each
address; one that numbers those to the new address of a Responder from 1 is
ignored until the next token. Senders whose MessageNonce has another layout
(other policies) are not checked, nor is a sender once one of its numbers is
a quarter of the number space or more away from the last one: a sequence does
not produce that under one token (a copy of an earlier message is older), so
its MessageNonces are not numbered as Table 156 says (random, for instance).

`sks.Puller` reads the configuration of a runtime (at once, then every
`Interval`): for every SecurityGroupId of a WriterGroup, ReaderGroup or
DataSetReader with Sign or SignAndEncrypt whose SecurityKeyServices name an
SKS with ApplicationType SERVER (the pull model, Part 14 §6.2.5.4 Table 40;
a DataSetReader without them takes those of its group), and whose keys the
runtime has from no other source, it starts a `KeySource` on the first SKS
that answers and sets it with `SetKeySource`. A first fetch that fails on
every SKS is tried again with backoff (`MinRetry` to `MaxRetry` of its `Source`),
and it and every later one after the `0:SksPullRetryInterval` of the
ConnectionProperties in place of the backoff (§6.2.7.4 Table 47; the shortest of
the connections of the SecurityGroupId, as it was when the first fetch began);
until then the group has no keys (§5.4.5.3: PreOperational). When the
configuration no longer has the SecurityGroupId, the Puller removes and
closes its KeySource; `Close` removes them all. A change of the SKSs of a
SecurityGroupId begins a first fetch that is not done again, and a KeySource set
by the application ends it; the Puller replaces and removes only KeySources it
set itself (`ReplaceKeySource`). `sks.EndpointDialer` is its
usual `Dial`: GetEndpoints on the DiscoveryUrls of the element (its
EndpointUrl without them), the SignAndEncrypt endpoint of its
SecurityPolicyUri (`opcua.SelectEndpoint`), its ApplicationUri checked
against the endpoint's (`Bad_ServerUriInvalid`); an element that is not a
pull SKS is `sks.ErrEndpoint`. Without an ApplicationUri the client connects to
the host of the DiscoveryUrl, with the port and path of the endpoint, and the
certificate of the endpoint has to be for that host
(`Bad_CertificateHostNameInvalid`, Part 4 §6.1.3 Table 100). With `EndpointDialer.KeyCredentials`
(`Server.KeyCredentials`) an element that has USERNAME in its
UserIdentityTokens is called with the user name and password of the
KeyCredential whose ResourceUri is the ApplicationUri of the SKS and whose
ProfileUri is `pubsub.ProfileUserNamePassword` (Table 40). It is sent over
SignAndEncrypt only and to an endpoint of its EndpointUrls only, whatever the
Options of the dialer; without one Dial uses the identity of the Options if
`AuthType` is one of the UserIdentityTokens and else fails with
`sks.ErrKeyCredential`. `fxserver.ConnectionOptions.SecurityKeys`
starts one for an AutomationComponent (docs/uafx.md).

A go-opcua server becomes a Security Key Service with
`srv.EnableSecurityKeyService(ks)` (GetSecurityKeys, GetSecurityGroup,
AddSecurityGroup, RemoveSecurityGroup, AddSecurityGroupFolder,
RemoveSecurityGroupFolder, and InvalidateKeys and ForceKeyRotation of every
SecurityGroup; keys are only handed out over encrypted channels (docs/security.md) and, by
default, not to anonymous users; the configuration Methods, which carry no
keys, need a signed channel, §8.4.2 to §8.5.3) and accepts pushed keys with
`srv.EnableSecurityKeyPush` ([Pushed keys](#pushed-keys));
[Push model](#push-model) is the SKS side of that.
The past, current and future keys of a SecurityGroup fit the Keys array of
one GetSecurityKeys result (65535): the Method AddSecurityGroup adjusts a
`MaxPastKeyCount` + `MaxFutureKeyCount` above 65534 to the limit ("If the
requested value exceeds the limits defined by the SKS, the value is
adjusted", §8.5.2), and `KeyService.AddSecurityGroup` refuses it. A KeyLifetime
below 100 ms is adjusted to that (negative ones too) and one above 292 years to
that; NaN is `Bad_InvalidArgument`. A KeyLifetime of 0 is 1 hour, a
MaxFutureKeyCount of 0 is 2 (with the current key, the keys of the smallest
push) and a null or empty SecurityPolicyUri that of PubSub-Aes256-CTR, the
defaults of the SKS; another SecurityPolicyUri the SKS does not support is
`Bad_InvalidArgument`. Those it supports are the SupportedSecurityPolicyUris of
PublishSubscribe.SecurityGroups, the default first (§8.5.1). The
`SecurityGroupConfig` of the Go API has no defaults: a MaxFutureKeyCount of 0
is no future keys.
An `AddSecurityGroup` of a SecurityGroup the SKS has with the same
parameters (SecurityPolicyUri, KeyLifetime, MaxFutureKeyCount,
MaxPastKeyCount, folder) returns its SecurityGroupId and NodeId with
`Good_DataIgnored`; with other parameters it is `Bad_NodeIdExists` (Part 14
§8.5.2). GetSecurityGroup of an unknown SecurityGroupId is `Bad_NoMatch`
(§8.3.3).

A KeyService keeps at most 256 SecurityGroups (`security.WithMaxSecurityGroups`,
`security.DefaultMaxSecurityGroups`) with at most 64 MiB of key material and
configuration together (`security.WithMaxKeyBytes`, `security.DefaultMaxKeyBytes`). A
SecurityGroup counts for the most keys it keeps, `MaxPastKeyCount` + 1 +
`MaxFutureKeyCount`, times the key length of its SecurityPolicy (68 bytes for
PubSub-Aes256-CTR, 52 for PubSub-Aes128-CTR), for the future keys above a
smaller `MaxFutureKeyCount` that a modification left, and for its SecurityGroupId,
SecurityGroupFolder names, RolePermissions and GroupProperties; the memory of the
keys is about twice their key material. The server keeps at most 256
SecurityGroupFolders (`security.WithMaxSecurityGroupFolders`; every folder counts,
those made for the folder of a SecurityGroup too, which are not refused), and each
`KeyPusher` at most 256 push targets and 256 push target folders
(`security.WithMaxPushTargets`, `security.WithMaxPushTargetFolders`, options of its
KeyService; every folder of a path counts). The PushTargetProperties of a push
target take at most 64 KiB encoded (`Bad_InvalidArgument`). AddSecurityGroupFolder,
AddPushTarget, AddPushTargetFolder, `KeyPusher.AddPushTarget`, `KeyPusher.AddFolder`
and the push targets of a CloseAndUpdate or `UpdateConfiguration` above a limit are
`Bad_ResourceUnavailable` (`security.ErrPushTargetLimit`) before a node is made. Ten past and ten future keys of 256
SecurityGroups of PubSub-Aes256-CTR take 357 KiB. The Method AddSecurityGroup,
`KeyService.AddSecurityGroup` and a CloseAndUpdate or `UpdateConfiguration` that
would go above a limit are `Bad_ResourceUnavailable` ("all resources were in
use", OPC 10000-4 §7.38.2; Part 14 §8.5.2 names no code for it,
`security.ErrSecurityGroupLimit`) before keys are generated, and change nothing;
an id in use stays `Bad_NodeIdExists` or `Good_DataIgnored`. RemoveSecurityGroup
frees a place. The SecurityGroups there keep their keys: what `OpenKeyService`
loads is not refused, and a change that makes no more SecurityGroups or key
material is made above a limit too. `KeyService.LimitRefusals` counts the
refusals of the KeyService and its KeyPushers (`KeyService.Limits` has the
limits); a server with `EnableSecurityKeyService` logs them, and those of
AddSecurityGroupFolder, at Warn, at most once a minute, after the Method released
its locks. `math.MaxInt` and
`math.MaxInt64` set no limit, as before v1.54.0: the SecurityGroups, folders, push
targets and their nodes are then bounded only by the memory of the process, and
every caller the Authorizer allows to add them (`security.DefaultAuthorizer`:
every one with a user identity) can use it up.

SecurityGroups are in SecurityGroupFolders (`SecurityGroupFolder` of the
`SecurityGroupConfig`, or AddSecurityGroupFolder), which their parent folder
organizes (§8.5.1). RemoveSecurityGroupFolder removes the SecurityGroups and
folders in it (§8.5.5), and needs the authorization to remove each of those
groups; a folder that a SecurityGroup is removed from stays. §8.5.4 and §8.5.5
name no channel for the two Methods; they need a signed one, the
AccessRestrictions of SecurityGroups in the NodeSet.

Keys change before their KeyLifetime ends with

- `KeyService.ForceKeyRotation` and the Method ForceKeyRotation (§8.4.3): the
  next key is the current one now; the future keys stay valid, and the key
  before is a past key;
- `KeyService.InvalidateKeys` and the Method InvalidateKeys (§8.4.2): no key
  of the group is valid any more, past keys included ("makes all keys invalid
  immediately", §8.4.3), and the new current key has the SecurityTokenId after
  the last future one.

A `KeyPusher` pushes the keys at once. A puller has them at its next fetch;
a `sks.KeySource` fetches when it receives a message with a token just after
those it holds. A `KeyRing` that is given a first token it holds goes on with
its list; "If the FirstTokenId is unknown, the existing list shall be
discarded and replaced" (§8.3.2; §9.1.3.3 for pushed keys), so messages under
the keys before are rejected from then on. That holds without an
InvalidateKeys too: a source that asks for no future keys (`NoFutureKeys`, a
MaxFutureKeyCount of 0) gets an unknown token at every key change and keeps no
past key, and static keys that change with `SetKeys` need lists that overlap
(`SetKeys(uri, 1, {k1, k2}, ...)`, then `SetKeys(uri, 2, {k2, k3}, ...)`).
A DataSetMessage or Action message with the Force key reset bit in its
security header ("This bit is set if all keys will be made invalid", §7.2.4.4.2
Table 154) makes the Subscriber ask its KeySource for new keys, if it is a
`security.KeyRequester`: a `sks.KeySource` fetches, at most once per MinRetry.
Only a message that passed the verification of its signature and its
MessageNonce check does that, so neither a forged nor a replayed one. A
Publisher does not set the bit, see [LIMITATIONS.md](../LIMITATIONS.md).

### Expired keys

A key expires when the next one is due. A `KeyRing` whose last key expired
keeps using it (`Stale`), for two KeyLifetimes: "If the last available key
expires and the Publisher does not receive a new key in two times the
KeyLifetime it shall go into Error state and shall stop sending messages
secured with the expired key. If a Subscriber receives messages for a key
longer than two times the KeyLifetime it shall stop processing messages with
the expired key" (Part 14 §6.2.12.2 Table 89). Then `CurrentKeys` and
`KeysForToken` return `security.ErrKeyExpired`, which wraps `ErrNoKeys`; past
keys end the same way. Table 89 does not say when the two KeyLifetimes of the
Subscriber begin; they are counted from the expiry of the key as those of the
Publisher, so that a Subscriber processes what a Publisher may still send.

- A WriterGroup with an expired key is in Error, its writers are Paused and
  nothing is sent; a DataSetReader of an expired key is in Error, its
  OverrideValueHandling applies and messages secured with the key are refused
  ("If the updates fail and the PubSub components do not have up to date key
  material, the state of the affected components change to Error", §5.4.5.3).
  The keys of readers are checked every second, those of a WriterGroup at every
  publishing interval.
- Components that never had keys stay PreOperational (§5.4.5.3).
- After a pull, a push or `SetKeys` with new keys a WriterGroup is Operational
  at its next check and a DataSetReader PreOperational until its next message
  (§6.2.1 Table 2). An expired key that the SKS names as the current one is
  valid again; the replay protection of its messages goes on.
- Keys without a KeyLifetime (0) do not expire, nor do those of a KeySource of
  the application that does not return `ErrKeyExpired`.

### Pushed keys

`srv.EnableSecurityKeyPush(rings)` serves SetSecurityKeys (Part 14 §9.1.3.3):
the keys go into the `KeyRing` of the SecurityGroupId in `rings`, unknown ones
are `Bad_NotFound`. "The OPC UA Client calling this Method shall be the SKS
application with the ApplicationUri that matches the ApplicationUri in the
SecurityKeyServices parameter of the WriterGroup, ReaderGroup or DataSetReader
objects using the SecurityGroupId": the client certificate of the secure
channel must be for the ApplicationUri of one of those elements, else the call
is `Bad_UserAccessDenied`. The Authorizer (`server.SKSAuthorizer`) decides as
well.

```go
group := pubsub.Secure(pubsub.ReaderGroup("rg", reader), ua.MessageSecurityModeSignAndEncrypt, "line1")
group.SecurityKeyServices = []*ua.EndpointDescription{{ // §6.2.5.4 Table 40, CLIENT: pushed keys
    Server:       &ua.ApplicationDescription{ApplicationURI: "urn:plant:sks", ApplicationType: ua.ApplicationTypeClient},
    SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
}}
```

- The configuration is that of the PubSub runtime of the server
  (`server.WithPubSub`), read at every call, or that of
  `server.SKSConfiguration(rt.Configuration)` for another runtime. A server
  with neither knows no such objects: the Authorizer alone decides.
- Objects use a SecurityGroupId when their SecurityMode is Sign or
  SignAndEncrypt. A DataSetReader without SecurityKeyServices has those of
  its ReaderGroup (§6.2.9.11). One match is enough: the elements may be
  redundant SKS.
- A configuration without an object that uses the SecurityGroupId, or whose
  objects name no SKS, lets no caller set its keys. Nor does one whose objects name
  several SKSs, which a runtime refuses ([One SKS for a SecurityGroupId](#one-sks-for-a-securitygroupid)).
- When the configuration names another SKS than the one whose keys a KeyRing has, the
  first push of the new one replaces them all (`KeyRing.ReplaceKeys`): its token ids
  have nothing to do with the earlier ones.
- "The main key for the identification of the SKS is the ApplicationUri"
  (§6.2.5.4): the ApplicationType and the other fields are not compared.

### One SKS for a SecurityGroupId

"The combination of SecurityGroupId and SKS ApplicationUri is the unique key for a
SecurityGroup in a PubSub application" (Part 14 §6.2.5.4): the same SecurityGroupId of
two SKSs is two SecurityGroups. This implementation has the keys of a SecurityGroup by
its SecurityGroupId alone (KeySources, KeyRings, SetSecurityKeys), so it cannot
keep those two apart, and would let the keys of one replace those of the other. It
therefore refuses a configuration that has both. That is a safeguard of this
implementation, not a rule of Part 14.

What refers to the same SKS shares the SecurityGroup: any number of WriterGroups,
ReaderGroups and DataSetReaders, on any connections. The SecurityKeyServices compared are
the effective ones: those of the object, for a DataSetReader without any those of its
ReaderGroup, and without those the DefaultSecurityKeyServices (§6.2.12.4). They are compared
by the ApplicationUri, "the main key for the identification of the SKS", not by their
bytes:

| SecurityKeyServices of two objects with one SecurityGroupId | |
|---|---|
| The same ApplicationUris, in any order, with other discovery URLs, security policies or ApplicationTypes (pull and push) | shared |
| One inherits (from its ReaderGroup or the default), the other names the same | shared |
| One has none at all, also no default | shared: it names no SKS |
| Other ApplicationUris | refused |
| A redundant set and only some of it | refused: "each Server in the redundant set shall have one entry in the array" (§6.2.5.4), so they are two sets |
| Elements without an ApplicationUri | shared if their URLs are the same. Refused otherwise, also beside one that has an ApplicationUri: whether it is the same SKS cannot be known |

A local KeySource (`pubsub.WithKeySource`) does not change the result: neither is it a
second SKS, nor does it allow two.

The check is at every way into the configuration, before anything changes:
`pubsub.Validate`, `pubsub.New` and the changes of a runtime (`*pubsub.ConfigError`),
`server.New`, the configuration Methods (`Bad_ConfigurationError`), CloseAndUpdate
(`Bad_ConfigurationError` for the element, or for the Method when its
DefaultSecurityKeyServices make the conflict), UAFX EstablishConnections, and what
is restored: a server of `server.WithPubSubStore` does not start
([recovery](#before-an-upgrade)), and the record of a persistent UAFX
endpoint is quarantined. To resolve it, give both
objects the same SecurityKeyServices, or one of them another SecurityGroupId.
`pubsub.WithDefaultSecurityKeyServices` is the default for a runtime without a server. An
`sks.Puller` whose own `DefaultSecurityKeyServices` make a conflict pulls nothing for the
SecurityGroup and reports it to `OnError`.

### Push model

An SKS pushes keys to the Publishers and Subscribers that do not pull them
(Part 14 §5.4.5.3 Figure 12, §8.6, §8.7): it opens a SignAndEncrypt session
to each push target and calls SetSecurityKeys. `security.KeyPusher` does
this for the SecurityGroups of a `security.KeyService`, with or without a
server; `sks.PushDialer` opens its sessions:

```go
dialer := &sks.PushDialer{
    Options:     []opcua.Option{opcua.Certificate(cert), opcua.PrivateKey(key), opcua.TrustedCertificates(trusted...)},
    Certificate: cert,
}
pusher, err := security.NewKeyPusher(ks, security.KeyPusherConfig{
    Dial:    dialer.Dial,
    OnError: func(applicationURI, securityGroupID string, err error) { /* log */ },
})
defer pusher.Close() // cancels and joins the pushes

err = pusher.AddPushTarget(security.PushTarget{
    ApplicationURI:    "urn:plant:sensor1",
    EndpointURL:       "opc.tcp://sensor1:4840",
    SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
    RequestedKeyCount: 3,
    RetryInterval:     30 * time.Second,
})
_, err = pusher.ConnectSecurityGroup("urn:plant:sensor1", "line1")

// Opt in: the push targets in the address space, and the Methods.
sksrv, err := srv.EnableSecurityKeyService(ks, server.SKSKeyPusher(pusher))
```

With `server.SKSKeyPusher` PublishSubscribe.KeyPushTargets and every folder
below it have AddPushTarget, RemovePushTarget, AddPushTargetFolder and
RemovePushTargetFolder, and every push target is a PubSubKeyPushTargetType
Object with its Properties, ConnectSecurityGroups, DisconnectSecurityGroups,
TriggerKeyUpdate and a HasPushedSecurityGroup Reference to each SecurityGroup
connected to it. The Go API and the Methods change the same state.

When keys are pushed:

- at once when a SecurityGroup is connected to a target, connected again
  (`Good_EntryReplaced`), or by TriggerKeyUpdate;
- then "in a period of half the KeyLifetime" (§8.6.2): at every key change
  and half a KeyLifetime after it;
- at once when InvalidateKeys or ForceKeyRotation changed the keys (§8.4.2,
  §8.4.3);
- after a failure, again after RetryInterval, or at the next of those times
  if that is sooner (§5.4.5.3: retry "at a faster rate than the key
  lifetime").

Each target has its own goroutine and opens one session per round, so that a
target that does not answer does not delay another. `KeyPusherConfig.Timeout`
(30 s) bounds the connection and each SetSecurityKeys call. A push has the
current key and RequestedKeyCount - 1 future keys. The copies of the keys a
push takes from the KeyService are cleared after the call, and the errors
have no keys.

**Library interpretations** (the specification leaves these open):

- §8.6.2 has the SKS push "the previous security key, the current key, and
  at least one future key". SetSecurityKeys (§9.1.3.3) has no argument for a
  previous key, so it is not pushed; a target keeps the one it was given
  before. RequestedKeyCount, "the number of keys that are to be pushed",
  counts the current key and the future keys.
- A SecurityGroup with fewer future keys than that (MaxFutureKeyCount) is
  pushed with those it has. One with a MaxFutureKeyCount of 0 is pushed the
  current key only, at every key change.
- ConnectSecurityGroups, AddPushTarget and TriggerKeyUpdate do not wait for
  a push; its result is in LastPushExecutionTime, LastPushErrorTime and
  OnError. Those times are the ends of the pushes of any SecurityGroup of
  the target.
- An ApplicationUri is one push target of the SKS: AddPushTarget of one in
  another folder is `Bad_NodeIdExists`, as AddSecurityGroup is.
- The least RetryInterval is 100 ms, and the same time is left between two
  scheduled pushes of a SecurityGroup. EndpointUrl is an opc.tcp, opc.wss or
  opc.https URL without user information; names have at most 512 bytes.
  SecurityPolicyUri is a policy of the client other than None. A
  UserTokenType other than Anonymous is refused unless
  `KeyPusherConfig.UserTokenTypes` has it; only its TokenType is used. Each
  of these is `Bad_InvalidArgument` with `Bad_OutOfRange` for the argument.
- DisconnectSecurityGroups of a SecurityGroup that is not connected is Good.
  RemovePushTarget and RemovePushTargetFolder of one that is not in that
  folder are `Bad_NodeIdUnknown`.
- AddPushTargetFolder and RemovePushTargetFolder, for which §8.7.4 and
  §8.7.5 name no channel, need a signed one as the others do.
- One caller that is not allowed to connect one of the SecurityGroups of
  ConnectSecurityGroups fails the call (`Bad_UserAccessDenied`); none is
  connected.
- Removing a push target cancels a push in progress and does not wait for
  it: a SetSecurityKeys request already sent may still be executed.

The PubSubKeyPushTargets of a PubSubConfiguration file:
[SecurityGroups and push targets](#securitygroups-and-push-targets).

### SKS persistence

The SecurityGroups of a KeyService and the push targets of a KeyPusher live in
memory. `pubsub/sksstore` keeps them in a directory, opt in:

```go
st, err := sksstore.OpenDir(ctx, "/var/lib/sks", sksstore.Options{Owner: "urn:plant:sks"})
defer st.Close()
ks, err := security.OpenKeyService(ctx, st)                                    // instead of NewKeyService
pusher, err := security.NewKeyPusher(ks, security.KeyPusherConfig{Dial: dialer.Dial, Store: st})
```

- A change of the Go API or of a Method is written in one atomic write before
  it is made. One the store refuses is `Bad_InternalError` and changes
  nothing. After a write with an unknown outcome the store refuses writes
  until it holds the state before that change again: at its next write, or
  with `Settle`.
- **The store has no keys.** A restored SecurityGroup has new keys, with
  SecurityTokenIds beyond those it had, as after InvalidateKeys ("The new
  current SecurityTokenId shall be incremented beyond the SecurityTokenId of
  the last invalidated future key", Part 14 §8.4.2). A restart of the SKS is
  therefore an unplanned key rotation: Publishers and Subscribers that pull
  change keys at their next fetch, and those with future keys of the old
  list may use different keys until then. Push targets get the new keys at
  once ("The first push is started at the time a SecurityGroup is assigned",
  §8.6.2).
- "The SecurityTokenId is incremented by 1 each time the KeyLifetime elapses
  even if no keys are requested" (§8.3.2): the time the SKS was not running
  counts, by the clock. The store holds a reservation: the last
  SecurityTokenId the SKS may hand out before its next write, 64 after the
  last key of the group (`security.WithReservedTokenIDs`). A key change on
  time within it needs no write. Past half of it, a write of a new one starts
  in the background; a key change that needs a SecurityTokenId after it
  starts one too and hands out no key until it is written (`ErrStoreBusy`;
  the current key is past its KeyLifetime). A reservation starts after that of an earlier write whose
  outcome is not known. A restart starts after the
  reservation, as many again (a store of v1.80.0 and before holds the last
  SecurityTokenId) and the KeyLifetimes elapsed, at least one: a clock set
  back over the restart repeats no SecurityTokenId. A group whose
  SecurityTokenIds would pass a full cycle since the last write (the
  reservation, the KeyLifetimes since and its keys) is not restored:
  `OpenKeyService` fails with Bad_InvalidState.
- `InvalidateKeys`, `RemoveSecurityGroup`, and an `UpdateConfiguration`
  that removes, replaces or invalidates the keys of a SecurityGroup, withdraw
  its keys before the store is written: none is handed out while it runs,
  nor after a write that failed or whose outcome is not known
  (`security.ErrKeysWithdrawn`, which wraps `ErrNoKeys`), until a repeated
  change is written. `ForceKeyRotation` keeps the future keys valid
  (§8.4.3), withdraws nothing and is refused on withdrawn keys. A change
  refused before its write withdraws nothing; keys handed out before are not
  called back. A restart gives new keys.
- A removed SecurityGroup leaves a tombstone, its reservation, for the time
  its keys may still be held: (MaxPastKeyCount + MaxFutureKeyCount + 1)
  KeyLifetimes, at most a century. A SecurityGroup created with its id
  within that time, by `AddSecurityGroup` or `UpdateConfiguration`, starts
  after it; one that replaces a SecurityGroup in an update starts after the
  reservation of the replaced one. After that time it starts at 1. Part 14
  §8.3.2 does not say how SecurityTokenIds continue for a SecurityGroup
  created again. The undo of an update starts a SecurityGroup it creates again
  after them as well. There are at most as many tombstones that have not
  expired as the KeyService keeps SecurityGroups: a removal beyond that fails
  with `ErrSecurityGroupLimit` until one expires. With a store the tombstone survives a restart
  (`StoredGroup.RemovedUntil`; `sksstore` keeps it as a record of its own,
  which v1.83.0 and before do not open).
- Not stored: SecurityGroupFolders of AddSecurityGroupFolder that no
  SecurityGroup is in, the times of the last push and error of a push target,
  and the UserTokenPolicy fields that are not used (the store has no
  identity; `PushDialer` has those).
- The RolePermissions, GroupProperties and PushTargetProperties are stored with
  the URIs of their namespaces, if `Options.Namespaces` returns the
  NamespaceArray of the server: one in a namespace it does not have is not
  stored, and fails the next start (`sksstore.ErrNamespace`), so that a RoleId
  never names another role. Without the function only those of namespace 0 are
  stored.
- A SecurityGroup removed while the push targets could not be written is
  removed from them when a SecurityGroup is added, or at the next start, which
  fails if they cannot be written then.
- Each SecurityGroup that is added has an instance (`StoredGroup.Instance`),
  which the push targets connected to it are stored with
  (`StoredTarget.Instances`): a push target is not connected to a SecurityGroup
  that was removed and added again with the same id while there was no
  KeyPusher. Connect it again if it is to have the keys.
- The records have `sksstore.CurrentSchema` 2. Those of version 1 are read, as
  SecurityGroups without instances; a library that writes version 1 refuses a
  store of version 2 (`fxstore.ErrSchema`).

Other backends implement `security.SecurityGroupStore` and
`security.PushTargetStore`. The KeyService writes the SecurityGroups one
change at a time, without its lock: keys and SecurityGroups are served while
the store runs, and a SecurityGroup whose change is being written does not
rotate (its current key is served within its KeyLifetime, none after it). A
change waits at most `security.WithStoreWait` (default 10 s) for the write of
another and then fails with `security.ErrStoreBusy` (Bad_ServerTooBusy); so
does a change the store makes itself. A store that does not return keeps the
writes fenced: no timeout releases them. The KeyPusher writes its
`PushTargetStore` the same way, one change at a time without its lock: push
targets are shown and keys pushed meanwhile, and its other changes wait at
most `WithStoreWait` of its KeyService (`ErrStoreBusy`). An
`UpdateConfiguration` with push targets holds both gates, the KeyPusher's
first, and writes the push targets after the SecurityGroups. A SecurityGroup
removed while a change of the push targets is written is disconnected after
`WithStoreWait` at the latest; the store holds the connection until the next
write (`SettleUpdate`).

## TransportSettings

The runtime executes these TransportSettings and refuses any other:

| Component | Datagram transport | Broker transport |
|---|---|---|
| PubSubConnection | `DatagramConnectionTransportDataType`, `DatagramConnectionTransport2DataType` | `BrokerConnectionTransportDataType` ([credentials](#credentials-of-a-broker)) |
| WriterGroup | `DatagramWriterGroupTransportDataType`, `DatagramWriterGroupTransport2DataType` | `BrokerWriterGroupTransportDataType` |
| DataSetWriter | none (Part 14 §6.4.1.5) | `BrokerDataSetWriterTransportDataType` |
| ReaderGroup | none (§6.4.1.4) | none (§6.4.2.4) |
| DataSetReader | `DatagramDataSetReaderTransportDataType` | `BrokerDataSetReaderTransportDataType` |

| TransportSettings | Result |
|---|---|
| Absent (nil), or the null ExtensionObject: TypeId `i=0`, Encoding 0, no body (Part 6 §5.2.2.15) | Nothing is configured |
| A type of the table in its place | Checked and applied |
| A type of the table in another place or on the other transport | Refused |
| A type the library does not know, with a body, with a body without bytes or without one | Refused |
| A known type without a body, with a body without bytes, or with an XML body | Refused |
| A body without a type, or an Encoding without a type or body | Refused |
| A type that decodes and is not in the table: registered with `ua.RegisterExtensionObject`, or known by its DataTypeDefinition | Refused |
| A body of a known type that does not decode | The decoder refuses the message or the file |

Refused is a `*ConfigError` (`Bad_ConfigurationError`). Its Path is the path
of the component and `TransportSettings`, its Msg has the encoding TypeId and
the reason: `pubsub: connection "c": writer group "wg": TransportSettings:
encoding TypeId ns=2;i=4711: a type that is not known, with a body that was
not decoded`. A value of a supported type that is refused names its field or
the structure. This applies to `Validate` and `New`, to every method of the
runtime that adds a component, to the configuration Methods, CloseAndUpdate
and UpdatePubSubConfiguration of a server, to a configuration restored from a
store and to the EstablishConnections of UAFX. A refused change leaves the
running components, the reserved ids and the store as they are. There is no
option to ignore TransportSettings.

"If no concrete subtype is defined for the transport mapping, the field shall
be null" (Part 14 §6.2.7.5.1, §6.2.6.7.1, §6.2.4.5.1, §6.2.8.2.1,
§6.2.9.13.1). Refusing every type that is not supported is library policy:
Part 14 does not say what becomes of one, and a runtime that skipped it would
not do what it asks for. For UAFX the StatusCode is that of Part 81
§6.2.4.3.9.2 for a "communication configuration [that] cannot be applied". The
policy is of the PubSub runtime only: package `ua` decodes an ExtensionObject
of an unknown type, as Part 6 §5.2.2.15 has it, and does not refuse it.

### Other ExtensionObjects

The same table of results applies to the other ExtensionObjects of the
configuration. The Path ends with the field.

| Field | Types | Absent or null |
|---|---|---|
| MessageSettings of a WriterGroup (§6.2.6.7.1) | `UadpWriterGroupMessageDataType`, `JsonWriterGroupMessageDataType` | the default masks of the library |
| MessageSettings of a DataSetWriter (§6.2.4.5.1) | `UadpDataSetWriterMessageDataType`, `JsonDataSetWriterMessageDataType`, as the group | the default masks of the library |
| MessageSettings of a ReaderGroup (§6.2.8.2.1) | none (§6.3.1.2, §6.3.2.2) | the only value |
| MessageSettings of a DataSetReader (§6.2.9.13.1) | `UadpDataSetReaderMessageDataType`, `JsonDataSetReaderMessageDataType` | no filter beyond the ids |
| SubscribedDataSet of a DataSetReader (§6.2.10) | `TargetVariablesDataType`, `SubscribedDataSetMirrorDataType` | the DataSets go to the DataSetHandlers only |
| DataSetSource of a PublishedDataSet (§6.2.3.5) | `PublishedDataItemsDataType`, `PublishedEventsDataType`, `PublishedActionDataType`, `PublishedActionMethodDataType` | an empty DataSet; refused if its DataSetMetaData has fields, as the runtime has no custom source |
| Address of a PubSubConnection (§6.2.7.3) | `NetworkAddressUrlDataType` with a Url | refused |
| DiscoveryAddress (§6.4.1.2.1) | `NetworkAddressUrlDataType` | the default of the transport ([UADP discovery](#uadp-discovery)) |
| Address of a datagram WriterGroup (§6.4.1.3.4) | `NetworkAddressUrlDataType` with a Url | the Address of the connection |
| Address of a datagram DataSetReader (§6.4.1.6.1) | none | the only value |

Part 14 says of MessageSettings what it says of TransportSettings ("If no
concrete subtype is defined for the message mapping, the field shall be null"),
and of the others which abstract type they have. That a subtype the runtime
does not know is refused is library policy for all of them.

### Credentials of a broker

The ResourceUri and AuthenticationProfileUri of broker TransportSettings name
the credentials (Part 14 §6.4.2.2 to §6.4.2.6): "to look up a configured key
from the corresponding KeyCredentialConfigurationType instance". On a server
those are the KeyCredentials of `server.WithKeyCredentials`:

```go
server.WithKeyCredentials(server.KeyCredential{Name: "plant broker", KeyCredential: pubsub.KeyCredential{
	ResourceURI:  "mqtts://line1@broker.example.com:8883", // the ResourceUri of the connection
	ProfileURI:   pubsub.ProfileMQTTUserName,               // or pubsub.ProfileAMQPSASLPlain
	EndpointURLs: []string{"mqtts://broker.example.com:8883"},
	CredentialID: "line1",
	Secret:       password,
}})
```

Without a server `pubsub.WithKeyCredentials` is the lookup. The
`WithTransportConfig` hook, which has the configuration of the connection and
comes first, sets any credentials in the `transport.Config`.

- The KeyCredential of a connection has its ResourceUri, its
  AuthenticationProfileUri as the ProfileUri (empty: "the transport will choose
  one", §6.4.2.2.2), a ProfileUri of the transport, and an EndpointUrl with the
  scheme, host and port of the broker. Who may configure a connection can thus
  not send the secret to another broker, nor without TLS to one whose
  EndpointUrls have TLS.
- Each has an Object in the KeyCredentialConfiguration folder (Part 12 §8.6.4,
  §8.6.5) with ResourceUri, ProfileUri, EndpointUrls and ServiceStatus, whose RolePermissions
  are for SecurityAdmin and ConfigureAdmin. The secret and the CredentialId are in no node, event, log
  or error; `pubsub.KeyCredential` prints and marshals without the secret.
- `Server.SetKeyCredential` replaces the CredentialId and the secret. A
  connection that is open keeps the ones it has until it is opened again, also
  when its transport reconnects.
- The ServiceStatus is that of the last time a connection was opened with the
  KeyCredential: Good, Bad_IdentityTokenRejected for a broker that refuses it,
  Bad_NoCommunication, or the StatusCode of an SKS (§8.6.5). Before the first time
  its Value is Bad_WaitingForInitialData. `KeyCredential.OnAttempt` tells the
  same without a server.
- `server.WithManagedKeyCredentials(save, creds...)` serves the push model (Part
  12 §8.6): CreateCredential of the folder and GetEncryptingKey, UpdateCredential and
  DeleteCredential of each Object, for SecurityAdmin over an encrypted channel only,
  whatever the AccessController. `save` keeps the KeyCredentials before a change
  takes effect; a failure of it is the result of the call, and there is no change.
  No method changes the EndpointUrls of a KeyCredential: who may create one cannot
  have an existing secret sent elsewhere. The secret is plain inside the encrypted
  channel, or encrypted once more with the key of GetEncryptingKey (§8.6.6): an
  RsaEncryptedSecret for a certificate of the server, or an EccEncryptedSecret for an
  ephemeral key, which is for one UpdateCredential and gone after a restart (Part 4
  §7.40.2.4, §7.40.2.5). The SecurityPolicies are those of the endpoints, the ECC ones
  with a trust list or a validator of client certificates only, which validates the
  signing certificate (Part 6 §6.8.3); another RequestedSecurityPolicyUri is revised,
  to that of the channel if it can be, and another SecurityPolicyUri of
  UpdateCredential is Bad_SecurityPolicyRejected. GetEncryptingKey does not compare its
  CredentialId with that of the KeyCredential (library interpretation). CreateCredential
  has no secret (§8.6.3). The client is `gds.Client.CreateKeyCredential`,
  `GetEncryptingKey`, `UpdateKeyCredential` and `DeleteKeyCredential`. The audit events
  (§8.6.9, §8.6.10) do not have the secret; the RolePermissions of the event types
  keep them from others than SecurityAdmin, with any AccessController, and an
  `EventAccessController` may withhold more.
- A PubSubConnection with one of the two is in the Error state, and nothing is
  opened, while neither the hook nor a KeyCredential gives credentials: no Username, no `username`
  connection property and no TLS client certificate (§6.4.2.2.2). It tries again
  as after any failure to open. An AuthenticationProfileUri without ResourceUri
  asks for credentials too (library interpretation).
- A value that is not empty of a WriterGroup or DataSetReader "overrides" that
  of the connection for its queue (§6.4.2.3.2, §6.4.2.6.2), one of a
  DataSetWriter that of the group for its QueueName and MetaDataQueueName
  (§6.4.2.5.2). A broker authenticates a transport once: the queues of each pair
  of ResourceUri and AuthenticationProfileUri have a transport of their own, with
  the KeyCredential of that pair and never the credentials of the connection,
  those of the hook included. A ClientID of the configuration gets a suffix per
  pair, as one client identifier has one session. While it is not open the
  WriterGroup, DataSetWriter or DataSetReader is in the Error state, and the
  others run.
- A PubSubConnection without the two whose queues all have some is not opened
  itself (§6.4.2.2.1: anonymous authentication is assumed "unless authentication
  settings are provided on a subordinated WriterGroup or a DataSetWriter").
- The requests of the Actions of a WriterGroup are received, and their responses
  sent, with the credentials of the group; the queue of the responses is that of
  the Requestor and has none configured (library interpretation). A request that
  arrives on another transport of the connection is not for the group. The
  ActionMetaData have those of the DataSetWriter for its MetaDataQueueName, and
  the ActionResponder message and `CallAction` those of the connection.
- Refused is such a value of a DataSetWriter without a QueueName or
  MetaDataQueueName, for Actions without a MetaDataQueueName: their QueueName is
  "Not used" (§6.2.11.2.3 Table 85).

## Datagram QoS

Two things are kept apart here:

- **QoS delivery is not implemented.** The datagram transports (UDP,
  Ethernet) deliver best effort only. The PCP of an `opc.eth://` address is
  set by the address, not by a QoS.
- **The QoS configuration of both sides is validated**: the settings of
  WriterGroups, DataSetReaders and PubSubConnections. A QoS that is asked for
  and cannot be delivered is refused; it is never sent or received best
  effort instead.

There is no option to accept such a QoS.

The `QosCategory` and `DatagramQos` of a
`DatagramWriterGroupTransport2DataType` (Part 14 §6.4.1.3.5, §6.4.1.3.6), of a
`DatagramDataSetReaderTransportDataType` (§6.4.1.6.2, §6.4.1.6.3) and of a
`DatagramConnectionTransport2DataType` (§6.4.1.2.5, §6.4.1.2.6) are checked
when the configuration is validated, created or changed. A violation is a
`*ConfigError` (`Bad_ConfigurationError`) whose Path names the connection,
the group, the reader and the field, as in
`connection "c": writer group "wg": TransportSettings.QosCategory` and
`connection "c": reader group "rg": reader "r": TransportSettings.QosCategory`;
nothing of the change is applied and the running components are not touched.
The rules:

- An empty `QosCategory` is best effort and needs a null or empty
  `DatagramQos` (Table 118).
- The elements of `DatagramQos` have concrete types, each at most once: in a
  WriterGroup subtypes of `TransmitQosDataType` (§6.4.1.3.6), in a
  DataSetReader subtypes of `ReceiveQosDataType` (§6.4.1.6.3), in a
  PubSubConnection subtypes of `QosDataType`, which are both (§6.4.1.2.6). A
  type the library does not know is allowed as a further element (Table 118).
- The priority category needs a `TransmitQosPriorityDataType` in a
  WriterGroup, a `ReceiveQosPriorityDataType` in a DataSetReader and one of
  them in a PubSubConnection (Table 118). It is then refused: the PriorityLabel is translated into the values on the wire by
  the PriorityMappingTable of the network interface (OPC 10000-22), and
  without an entry for it "the communication cannot be established"
  (§5.4.6.4). The runtime has no PriorityMappingTable. §5.4.6.4 names no
  state or StatusCode: refusing the configuration is a library
  interpretation.
- Any other `QosCategory` is refused (library interpretation: other
  specifications may define categories, the runtime provides none).
- One of these structures where it does not belong is refused, with or
  without a QoS ([TransportSettings](#transportsettings)). MessageSettings and
  SubscribedDataSets (TargetVariables, SubscribedDataSetMirror,
  StandaloneSubscribedDataSets) carry no QoS.

A DataSetReader with a `DatagramDataSetReaderTransportDataType` without a QoS
is best effort. Its Address "overwrites the Address on the PubSubConnection"
(§6.4.1.6.1): the reader takes DataSetMessages from that address only, with the
NetworkInterface in it. The URL is one of the transport of the connection. The
runtime opens each Address once for the enabled readers of a connection that have
it; while it cannot be opened they are in the Error state, and the runtime tries
again after the retry interval (`WithRetryInterval`). Probes and Actions on it are
ignored; announcements are taken from it, from the DiscoveryAddress and from the
shared address of the connection. A UDP address belongs to one PubSubConnection
(§7.3.2.1 to §7.3.2.3): an Address that another connection, or a reader of it,
receives from is a `*ConfigError`. A socket receives what is sent to the multicast
group it joined, not to other groups of its port that the host has joined
(`IP_MULTICAST_ALL` and `IPV6_MULTICAST_ALL` are 0 on Linux), and not what is
sent to an address of the host with that port (it is bound to the group; on
Windows, and for an IPv6 group of interface-local or link-local scope without a
NetworkInterface, it is bound to the wildcard address and receives that too). A Topic
(§6.4.1.6.4) is refused: it is "the unique name of the data stream from the
Publisher", no field of a NetworkMessage in a datagram has it (§7.3.2), and the
clause does not say how else a reader selects by it. A reader that ignored it
would take the messages of other data streams.

Two `QosCategory` values are the same when they are equal after the ASCII
letters of the scheme and the host of the URI are lower-cased (RFC 3986 §3.1,
§6.2.2.1); what follows the host, and a value that has no `://`, is compared as
it is. This is a library interpretation: Table 118 prints
`Opc.qos.cat://priority` and Part 82 §5.6.4.2 `opc.qos.cat://priority`. The
SupportedQos of UAFX is compared in the same way
([docs/uafx.md](uafx.md#qos)).

The RequestedDeliveryGuarantee of broker WriterGroups and DataSetWriters
(§6.4.2) is not a datagram QoS and is not affected.

### Before an upgrade

Versions before v1.43.0 ignored, and v1.43.0 refuses:

- the QoS of a WriterGroup or PubSubConnection, which they sent best effort;
- TransportSettings of a type they do not know, or without a decoded body, at
  every level;
- any TransportSettings of a ReaderGroup;
- MessageSettings, a SubscribedDataSet, a DiscoveryAddress and the Address of a
  DataSetReader of a type they do not know or without a decoded body, and
  MessageSettings of a ReaderGroup
  ([Other ExtensionObjects](#other-extensionobjects));
- a ResourceUri or AuthenticationProfileUri, other than that of its WriterGroup,
  of a DataSetWriter without a queue ([credentials](#credentials-of-a-broker));
- those of a PubSubConnection that are not for it;
- a HeaderLayoutUri of Part 14 Annex A beside parameters that are not those of
  the layout;
- a SamplingOffset or PublishingOffset that is not finite, and the
  PublishingInterval, ReceiveOffset and ProcessingOffset of a UADP DataSetReader;
- a second UDP connection with the Address of another one, such as a publishing
  and a receiving connection of one multicast group: put their WriterGroups and
  ReaderGroups into one connection ([UDP addresses](#udp-addresses));
- a PublisherId that is a zero UInteger or an empty String;
- a WriterGroupId or DataSetWriterId that another WriterGroup or DataSetWriter of
  the same PublisherId has, such as the DataSetWriterId 1 in each WriterGroup, or the
  same ids on two connections without a PublisherId: give each its own, and change
  the DataSetReaders with them.

They sent, and v1.43.0 does not send, the messages of a WriterGroup without an
Address on a connection to `opc.udp://localhost:port`: it is in the Error state
([UDP addresses](#udp-addresses)).

They connected without credentials to a broker whose PubSubConnection has a
ResourceUri or AuthenticationProfileUri, and ignored those of a WriterGroup,
DataSetWriter or DataSetReader; v1.43.0 does not
([credentials](#credentials-of-a-broker)).

They sent, and v1.43.0 sends as not valid, a RawData DataSet with a string
without MaxStringLength or an array without ArrayDimensions (see
[RawData](#rawdata)).

They stored TransportSettings they did not know without the body: such a
configuration reads `a type without a body`, whatever it was made from.
A DataSetReader on a datagram connection needs no check for the QoS: those
versions refused a `DatagramDataSetReaderTransportDataType` altogether.

Versions before v1.45.0 took a SecurityGroupId with the SecurityKeyServices of different
Security Key Services, which Part 14 allows and v1.45.0 refuses as a safeguard
([One SKS for a SecurityGroupId](#one-sks-for-a-securitygroupid)).

Part 14 says which configurations are not valid, not what a Publisher does that has
one. That it does not start, rather than leave out the components concerned, is a
policy of this library: two writers with one id cannot be told apart by a Subscriber,
and which of them is right is not for the library to decide. Nothing is quarantined,
renumbered or removed, and what is stored is not written.

| Configuration | What happens | The configuration |
|---|---|---|
| `pubsub.New`, `server.WithPubSub(cfg)` | `New` returns the `*ConfigError` | `cfg` is not changed |
| `server.WithPubSubStore` (since v1.43.0) | `Start` and `BuildPubSubModel` return it, and so does every change of the configuration; the server does not start | The store is not written |
| CloseAndUpdate, `UpdatePubSubConfiguration`, AddConnection, AddWriterGroup, AddDataSetWriter, AddReaderGroup, AddDataSetReader | `Bad_ConfigurationError`, in CloseAndUpdate of elements in the ReferencesResults; the server logs the `*ConfigError` (Warn), which a StatusCode does not tell. The valid configuration communicates on | Neither the configuration nor the store changes; reservations of ReserveIds stay |
| A persistent UAFX endpoint of a store of v1.42 | The server starts; the endpoint is not restored, its record is quarantined | The record stays, see [docs/uafx.md](uafx.md#qos) |

Check before the upgrade, with the new version of the library, the
configuration of the old one: the file or code it is made from, the
PubSubConfiguration file of the running server, or what
`srv.PubSub().Configuration()` returned (which has the components of the UAFX
endpoints too). It needs no server and opens no connection:

```go
// defaultPublisherID is that of WithDefaultPublisherID, or what ReserveIds and the
// DefaultDatagramPublisherId Property of the server have.
func check(cfg *ua.PubSubConfigurationDataType, defaultPublisherID uint64) error {
	if err := pubsub.Validate(cfg); err != nil { // a *pubsub.ConfigError: Path, Msg
		return err
	}
	// What has the default PublisherId in one connection, and gets it in another.
	ps, err := pubsub.New(cfg, pubsub.WithDefaultPublisherID(defaultPublisherID))
	if err != nil {
		return err
	}
	return ps.Close()
}
```

A PubSubConfiguration file is a `ua.UABinaryFileDataType` with a
`ua.PubSubConfiguration2DataType` (§9.1.3.7.1), which `remote.Client.ReadConfiguration`
also reads from a running server, over an encrypted channel:

```go
var f ua.UABinaryFileDataType
_, err := ua.Decode(b, &f) // b: the bytes of the file
eo, _ := f.Body.Value().(*ua.ExtensionObject)
cfg, _ := eo.Value.(*ua.PubSubConfiguration2DataType)
err = check(&ua.PubSubConfigurationDataType{
	PublishedDataSets: cfg.PublishedDataSets, Connections: cfg.Connections, Enabled: cfg.Enabled,
}, defaultPublisherID)
```

Both are complete in the examples `Validate` and `Validate (File)` of package `pubsub`
(`pubsub/example_validate_test.go`), for a configuration in Go and for a file.

`Validate` reports the first violation: correct it and run it again. To
correct a WriterGroupId or DataSetWriterId, give the component one that is free for
its PublisherId, or its PubSubConnection another PublisherId, and change the
DataSetReaders of the Subscribers at the same time. To
correct a QoS, set the `QosCategory` to "" and the `DatagramQos` to null, which
is how the messages were sent; to correct TransportSettings that were ignored,
set them to null; or remove the component, in the running server
of the old version (CloseAndUpdate with ElementModify, or RemoveGroup) or in
the code.

The recovery of a server of `server.WithPubSubStore` that does not start: the
error of `Start` names the component, and every further start fails with it and
writes nothing. Correct the configuration in the store of `server/pubsubstore`, with
the server stopped:

1. Copy the directory of the store.
2. Correct the configuration, as below.
3. For a WriterGroup with another DataSetWriterId set its GroupVersion to 0: the
   layout is another one (§6.3.1.1.2), and the server gives the WriterGroup a greater
   version than any that was published. The other WriterGroups keep theirs.
4. Start the server, then change the DataSetReaders of the Subscribers.

```go
st, err := pubsubstore.OpenDir(ctx, dir, pubsubstore.Options{Owner: appURI})
// namespaces is the NamespaceArray of the server.
// With an error that wraps pubsubstore.ErrNamespace, cfg is the configuration
// without the components the error names.
cfg, err := st.LoadPubSubConfiguration(ctx, namespaces)
// Edit cfg until pubsub.Validate returns nil for its components:
err = pubsub.Validate(&ua.PubSubConfigurationDataType{
	PublishedDataSets: cfg.PublishedDataSets, Connections: cfg.Connections, Enabled: cfg.Enabled,
})
err = st.StorePubSubConfiguration(ctx, cfg, namespaces)
err = st.Close()
```

It is complete in the example `Recovery` of package `pubsubstore`. A conflict with
the default PublisherId, which `Validate` does not know, fails the start as well:
use `check` above. So does one with the DefaultSecurityKeyServices of the
configuration (`cfg.DefaultSecurityKeyServices`): for the check, give them to the groups that
have no SecurityKeyServices
([One SKS for a SecurityGroupId](#one-sks-for-a-securitygroupid)).

To give the configuration up, move the directory of the store away (it is
the backup as well): the server then starts with the configuration of
`WithPubSub`.

## Capacities

What the library carries (the "Documentation - PubSub Capacities"
ConformanceUnit of the Part 14 Profiles). Where no limit is given, memory,
CPU and the network are the limit. The limits of what a sender can make a
Subscriber keep are in the [server guide](server-guide.md#gds-and-pubsub).

| Capacity | Limit |
|----------|-------|
| PubSubConnections of a runtime | no limit |
| WriterGroups, ReaderGroups | no limit; a WriterGroupId is 1 to 65535, unique for a PublisherId |
| DataSetWriters of a WriterGroup | the DataSetWriterIds, unique for a PublisherId (UInt16) |
| NetworkMessages per PublishingInterval | no limit; NetworkMessageNumber counts to 65535 |
| NetworkMessage size, UDP | `MaxNetworkMessageSize` of the group, at most 65507 bytes over IPv4 and 65527 bytes over IPv6 (also the size if 0) |
| DataSetMessages of a UADP NetworkMessage | 255 with PayloadHeader, those above go to further NetworkMessages; 1 with `AscendingWriterIdSingle`, with PromotedFields, and without PayloadHeader if the ordering is `Undefined` and the writers have no static position |
| Payload of a UADP NetworkMessage with several DataSetMessages | 65535 bytes, Sizes included (Part 14 §7.2.4.5.3); the DataSetMessages above it go to further NetworkMessages |
| Payload of a DataSetMessage alone in its NetworkMessage | `MaxNetworkMessageSize`; above it chunks (below), which the subscriber takes up to 2 MiB by default |
| Fields of a DataSetMessage | 65535 |
| PublishingInterval | any finite number of milliseconds above 0, fractions included; a group that cannot keep up skips intervals |

The shortest PublishingInterval a machine sustains depends on it and on the
group: the interval is a Go timer, without real-time guarantees.

## Timing in the PublishingInterval

A UADP WriterGroup without SamplingOffset and PublishingOffset publishes at its
start and then every PublishingInterval. With one of them it is scheduled
(Part 14 §6.3.1.1.1, §6.3.1.1.5, §6.3.1.1.6):

- A PublishingInterval begins at a multiple of its length since the epoch of the
  system clock, so that groups and machines with synchronized clocks agree.
- The group samples at its SamplingOffset. With a negative SamplingOffset it
  samples before the first PublishingOffset, by twice the time the last cycle
  needed to create its NetworkMessages (1 ms at least, half an interval at
  most). 0 samples at the beginning of the interval.
- A NetworkMessage, a chunk included, is sent at its PublishingOffset. After a
  single one the next NetworkMessages follow immediately; with several the n-th
  has the n-th, and those beyond the array an offset extrapolated from the last
  two. An offset behind the interval is sent at its end. With a negative one the
  PublishingOffset is not configured.
- A cycle that is late is not made up for: the next one begins with the next
  interval.

The offsets have to be finite.

A UADP DataSetReader with a PublishingInterval processes what it receives at its
ProcessingOffset (§6.3.1.4.7 to §6.3.1.4.9):

- The DataSetHandlers, the writes to the target variables and the mirror wait
  for the first ProcessingOffset from the reception on, in PublishingIntervals
  that begin as those of the publisher. What is received behind the offset is
  processed in the next interval, an offset behind the interval is its end. The
  DataSets then go to the delivery lane of the reader.
- The sequence numbers, the state, the counters and the MessageReceiveTimeout do
  not wait. The override values of a reader that times out are written at once,
  after what it received in time; what waits is discarded with a reader that is
  disabled or stopped.
- At most 1024 DataSetMessages of a reader wait, with 4194304 fields and an
  estimated 64 MiB together. With more they are processed at
  once, on the goroutine that receives; none is lost.
- With a negative ProcessingOffset, with a ProcessingOffset and a ReceiveOffset
  of 0 (the settings of a reader that has none) and without PublishingInterval a
  DataSet is processed when it is received.
- The ReceiveOffset says when a message is expected. Part 14 has no action for
  it: it is carried, and a message at another time is taken.

## RawData

A RawData field has no type and no length of its own (Part 14 §7.2.4.5.11), so
the DataSetMetaData says all of it:

- A String or ByteString is padded with zero bytes to its MaxStringLength, an
  array or matrix to its ArrayDimensions. The optional fields a Structure does
  not have are zero bytes of their size, a Union has the size of its longest
  field, the ByteStrings of an OptionSet the length of its highest bit. A matrix
  has its dimensions in front, as in Part 6 §5.2.5. The fields of a nested
  Structure follow the same rules, as its StructureDefinition in the
  DataSetMetaData says.
- `pubsub.Field.MaxStringLength` and `MaxArrayLength` set the bounds of a field.
  The server takes the ArrayDimensions of a Variable and its MaxStringLength
  Property.
- A DataSet that does not meet the restrictions (a string without
  MaxStringLength, an array without ArrayDimensions, an abstract DataType, a
  NodeId, QualifiedName, LocalizedText or the like) is sent with the valid bit false and counts as failed;
  `uadp.CheckRawData` tells why. So is a value that does not fit.
- RawData is for key frames: a writer with a KeyFrameCount sends a key frame
  where a delta frame would be due. Events have the Variant encoding
  (§7.2.4.5.7).
- A field with a Bad status or without value is sent as its default value, and
  the Status of the DataSetMessage is Uncertain_SubNormal, or Bad if no field has
  a value; with an Uncertain field it is Uncertain (§6.2.4.2 Table 34). Without
  Status in the DataSetMessageContentMask nothing would tell a default from a
  value: the DataSetMessage is sent as not valid.
- A reader gives its RawData fields the Uncertain Status of the header, and the
  fields of a DataSetMessage with a Bad Status no value.
- `uadp.Decode` takes fields without bounds too, which are not padded. A field is
  bounded by 64 MiB and Structures by `ua.MaxBinaryNestingDepth`. A field of a
  DataType whose values take no bytes (a Structure without fields) is refused.

With the Variant encoding an Uncertain field is a DataValue with its status,
a Bad one its StatusCode (Table 34).

In the JSON mapping RawData is not an encoding of its own: it leaves the UaType
out, of a Variant as of a DataValue (§6.2.4.2 Tables 32 and 35). It is an option
of the VerboseEncoding (FieldEncoding2 of the JsonDataSetMessageContentMask) and
ignored in the CompactEncoding (FieldEncoding1 and FieldEncoding2) and the
deprecated ReversibleFieldEncoding (FieldEncoding1), §6.3.2.3.1 Table 112.

The NodeIds and QualifiedNames in a JSON message have namespace URIs (Part 6
§5.4.2.10, §5.4.2.14). `pubsub.WithNamespaceArray` gives the runtime the array its
NamespaceIndexes are of, for a server its NamespaceArray (the runtime of
`server.WithPubSub` has it): a Publisher writes its URIs, and a Subscriber "must
map namespace indices in received messages" to its own (§6.2.3.2.2). Without it
the indexes are those of the `Namespaces` of the DataSetMetaData, and without these
they are written as they are. A URI the Subscriber does not know makes a NodeId of
namespace 0 with the JSON text as its String identifier (§5.4.2.10). The NodeIds
in a DataSetMetaData with `Namespaces` are always of these, also in the metadata
messages. The UaTypeIds a JSON message leaves out because the DataSetMetaData has
them take, added to its Structures, at most 32 times the bytes of the message or
16 MiB, a limit of this library; beyond that the message is malformed.

The NamespaceIndexes in a UADP message are those of the `Namespaces` of its
DataSetMetaData, and the runtime maps them from and to the array of
`pubsub.WithNamespaceArray`: NodeIds, ExpandedNodeIds, QualifiedNames and the
TypeIds of ExtensionObjects, whose body is decoded by the type registered here for
the mapped TypeId, also with RawData. A namespace the Subscriber does not know is
text, as in the JSON mapping. A Publisher sends a field with a namespace that the
`Namespaces` lack as `Bad_EncodingError`: there is no index for it. Without the
option, or without `Namespaces`, the indexes stay as they are.

The DataSetMetaData of a PublishedDataSet "shall be populated with the necessary
information", "all namespaces" included (§6.2.3.2.2). One without `Namespaces`
gets those of the array when the runtime starts, or when it is added to a runtime
that runs, before it is published. The array is part of the configuration from
then on and does not change: a Publisher "should keep the namespaces array in the
DataSetMetaData unchanged". Register the namespaces of a server before Start, or
set `Namespaces`; a change of the array needs a new MajorVersion.

The VerboseEncoding "is the recommended default encoding for DataSetMessages"
(§7.2.5.4.2). It needs FieldEncoding2 in the JsonDataSetMessageContentMask,
which `DefaultJSONDataSetMessageContentMask` does not have, so that subscribers
without DataSetMetaData find the UaType of each field. The fields of the
VerboseEncoding have no UaType and UaTypeId where the DataSetMetaData has a
concrete DataType, with and without RawData (§7.2.5.4.2). The NodeIds of a
DataSetMetaData with `Namespaces` are of these namespaces (§6.2.3.2.2), and are
compared by URI with the NamespaceArray of `EncodeOptions` and `DecodeOptions`.
A Go type without
`ua.RegisterDataTypeInfo`, or a value without a Go type, is the DataType whose
StructureDescription has its encoding as DefaultEncodingId, else that of
`pubsub.WithDataTypeEncodings`, which with `server.WithPubSub` has the
HasEncoding References of the server: the UaTypeId is a DataType (Part 6
§5.4.2.16). A subscriber needs the
DataSetMetaData, configured or from the metadata queue. Until that comes, a
DataSetReader with a MetaDataQueueName does not deliver DataSetMessages with
such fields (`VersionMismatches`; §6.2.9.4); one without queue and
DataSetMetaData takes the types from the JSON values. Without RawData a field of
an abstract DataType and of the ValueRanks Any and OneOrMoreDimensions is a
whole Variant (§7.2.5.4.3; Table 186 leaves the UaType out for these
ValueRanks).

Without these bits, where Table 112 has the deprecated NonReversibleEncoding
without UaType, the CompactEncoding is sent, and the UaType left out with
RawData. Events are
encoded as Variant when DataValue bits are set (§7.2.5.4.1). With the Variant
encoding a Bad field is its StatusCode there too, and the status of an Uncertain
one is not sent: the Status of the DataSetMessage is Uncertain (Table 35), and a
reader gives it to the fields that are not Bad. It needs the Status in the
JsonDataSetMessageContentMask, which the default one has.

A DataSetMessage that cannot be decoded, in a NetworkMessage with PayloadHeader
or at its DataSetOffset, fails for the readers that take it; the others and those
nobody reads do not matter. A NetworkMessage with a reserved bit in its flags is
malformed, a DataSetMessage with one is not decoded.

## Distribution and fixed layout

How the DataSetMessages of a UADP WriterGroup are distributed over
NetworkMessages (Part 14 §6.3.1.1.3):

- `Undefined` and `AscendingWriterId` fill up each NetworkMessage, in the order
  of the configuration or of the DataSetWriterIds, up to MaxNetworkMessageSize,
  the signature included (§6.2.5.5). A new one begins at 65535 bytes of payload
  (§7.2.4.5.3), with PayloadHeader at 255 DataSetMessages, at another
  DataSetClassId if the header carries it, and with PromotedFields for each
  DataSetMessage (Tables 97 and 154).
- `AscendingWriterIdSingle` sends one DataSetMessage per NetworkMessage.

A DataSetWriter with a NetworkMessageNumber and a DataSetOffset in its
UADPDataSetWriterMessageDataType has a static position (§6.3.1.3), with and
without PayloadHeader:

- Its DataSetMessage is at byte DataSetOffset of the NetworkMessage with that
  number. The offset counts from the beginning of the NetworkMessage, headers
  and security header included; that of the first DataSetMessage is the size of
  these headers (`uadp.Overhead`). The room up to the next DataSetOffset is
  filled with zero bytes.
- A DataSetMessage is padded to its ConfiguredSize with zero bytes; one that is
  larger is sent with the valid bit false and counts as failed (§6.3.1.3.3).
  The ConfiguredSize is applied without a static position too.
- The place of a writer that is disabled, or has no message in an interval, is
  sent with the valid bit false (§6.3.1.3.5). A NetworkMessage in which no
  writer has a message is not sent. The place of an event writer takes one
  event in an interval, the others follow in the next ones.
- The writers without a static position follow in NetworkMessages with higher
  numbers.
- A layout that cannot be sent as configured is an encode error and its
  messages are lost: nothing is sent in another place. That is a first
  DataSetOffset that is not the end of the headers, two writers at one offset,
  an order that contradicts the DataSetOrdering, or a NetworkMessage above
  MaxNetworkMessageSize.

A DataSetReader with UADPDataSetReaderMessageDataType settings (§6.3.1.4):

- GroupVersion: a NetworkMessage of another GroupVersion, or without one, is
  refused. It counts as VersionMismatch and FailedDataSetMessages, not as
  malformed, and the reader asks for the DataSetMetaData and the DataSetWriter
  configuration of its writer. It takes the GroupVersion of the messages, and the
  NetworkMessageNumber and DataSetOffset it was configured with, from the
  announcement with that GroupVersion, at once or with the next message of that
  version (§7.2.4.6.9); the message that shows the new version is lost. What it
  takes is of the running reader: the configuration, the address space and what
  is stored keep the configured values, with which a restarted reader begins.
  Without discovery the reader takes a new configuration. 0 takes any version and
  learns none.
- NetworkMessageNumber: the reader takes the NetworkMessages with this number;
  one without the field has number 1. 0 takes any.
- DataSetOffset: without PayloadHeader the reader takes the DataSetMessage at
  this byte of the NetworkMessage, and only that. Readers without DataSetOffset
  take the first DataSetMessage. A DataSetMessage that cannot be decoded at its
  offset fails for its reader only. With PayloadHeader the DataSetWriterId says
  which DataSetMessage is the reader's, and the offset is not used.
- DataSetClassId: the reader takes the NetworkMessages with this DataSetClassId
  in their header, and none without. Null takes any.

A WriterGroup or DataSetReader with a HeaderLayoutUri of Part 14 Annex A has to
have the parameters of the layout ("If a layout is selected, all affected
parameters shall be set to the values defined for the layout", §6.2.6.6,
§6.2.9.8), or the configuration is refused: the DataType of the PublisherId, the
ContentMasks, KeyFrameCount and DataSetOrdering. Those of a reader that are 0 are
not configured and not checked. Another URI is a custom layout and not checked,
and the layouts are not for Action writers (Annex A.1).

The GroupVersion of a UADP WriterGroup "reflects the time of the last layout
change of the content of the NetworkMessages published by the WriterGroup"
(§6.3.1.1.2), and follows its configuration:

- A new layout is another NetworkMessageContentMask of the group, or another
  DataSetWriterId, DataSetOffset, DataSetFieldContentMask,
  DataSetMessageContentMask or MinorVersion of the DataSet of one of its
  DataSetWriters (the list of §6.3.1.1.2), a new MajorVersion or other types of
  the fields, or a DataSetWriter added or removed. Enable and Disable, the
  PublishingInterval, the security and the addresses are none: a disabled
  DataSetWriter keeps its place (§6.3.1.3.1).
- A new layout gets the VersionTime of the change, or the GroupVersion before
  plus one if that is greater: two changes in one second, or a clock that was
  set back, give two versions ("If the version is updated, the new value shall
  be greater than the previous value", Part 4 §7.43). None wraps. The last 256 of
  the UInt32 (after `LastGroupVersion`) are for `BeginUndo`, which brings an earlier
  configuration back; a change that needs one of them fails with
  `ErrGroupVersionExhausted` before it is made (`CheckGroupVersions`).
- A configured GroupVersion is taken as it is, unless the group used it, or a
  greater one, for another layout. A lower one than the group has is refused
  (`ErrGroupVersionLower`), and so is one after `LastGroupVersion` for a group that
  has been used, all with `Bad_ConfigurationError`.
- The old layout that comes back after a new one was used gets a new version
  too: a subscriber may have the one between. A version that nothing outside
  the runtime saw is not used, and forgotten with its layout: a change that is
  refused costs none. A group that is removed and added again keeps its
  versions, as long as the runtime runs.
- With `server.WithPubSubStore` that holds across a restart too. The store has
  the GroupVersion of each WriterGroup it has, and one value for all the others: the
  greatest that was ever given out (`GroupVersionMark`). A group the store does not
  have gets a greater one, so that a WriterGroup that is removed and, after a
  restart, added again does not use a version subscribers know with another
  layout.

The guarantee that a version is not used for two layouts has limits:

- It is for versions this library gives out. A GroupVersion that is configured for
  a group the runtime does not know, as after a restart for a removed group, is taken
  as it is, and a configured one after `LastGroupVersion` does not count as given
  out, or a single one would end the versions of every group.
- Without a store a restart has only the clock: the versions start with the current
  time, and a clock that was set back, or more changes than seconds, can give one
  that was used. So it is for components of UAFX in a server without
  `WithPubSubStore`, and for a store that is lost or brought back from a backup.
- A WriterGroup that keeps its names and gets the PublisherId and WriterGroupId of
  another one, which was removed before a restart, keeps its own version,
  which may be one of the other group.

Where a restart cannot know whether a version was published, after a crash, an
undo, or with DataSetWriters that are not restored, the group gets the next
version rather than one it may have used. Such a step has a cost for subscribers: a
DataSetReader with the GroupVersion before drops the NetworkMessages (§6.3.1.4.1)
until it has the new one. A reader of this library
asks for the DataSetWriter configuration and follows the announcement; one that has
the version configured only, or whose publisher sends no announcements, has to be
configured again, or use GroupVersion 0. An ordinary restart whose configuration
is restored unchanged keeps the exact version.

On the wire and in a server:

- The GroupVersion is in one place, the MessageSettings of the group:
  `Configuration`, the GroupHeader, the DataSetWriter configuration announcement
  (sent before the first NetworkMessage of the new version, §7.2.4.6.9) and,
  on a server, the PubSubConfiguration file, the GroupVersion Property and the
  store have the same value. `EventGroupVersionChanged` reports a new one,
  `(*PubSub).GroupVersion` reads it.

A change in several steps, or one that may have to be undone, goes between
`BeginChange` (`BeginUndo` to bring back an earlier configuration) and
`Change.End`. The WriterGroups it adds and those whose DataSetWriters it changes
neither publish nor are announced nor execute Action requests meanwhile, and the
DataSetReaders it adds stay PreOperational and deliver nothing; the others go on.
`End(true)` lets them publish with the GroupVersion of the end, and receive;
`StandingConfiguration` is the configuration before. Every PubSub transaction of
a server is one. A runtime without a server has no store: an application that
stores the configuration stores `Configuration`, GroupVersions included, after a
change and calls `RestoreGroupVersions` with it before it adds its components
one by one; `New` with it keeps them anyway. One that leaves DataSetWriters out
stores the layout with the GroupVersion (`GroupLayout`, `WithGroupLayout`), as the
stored configuration does not tell it: the GroupVersion is then not used for the
layout without them, and is kept when they are added again before the runtime
publishes. `WithGroupLayout(g, nil)` is the configuration to add. The GroupVersions
must be stored before the change ends with `End(true)`.

PublisherIds are equal if their DataType and value are (Table 154): a reader for
the UInt16 7 does not take the messages of the UInt32 7. JSON carries a
PublisherId as a string, where the values decide.

The ConfigurationVersion of a DataSetMessage is compared with the
DataSetMetaData of the reader (§6.2.3.2.6, Table 162). Another MajorVersion is
refused. Another MinorVersion beside the same MajorVersion is taken, fields
were appended, and the reader asks for the new DataSetMetaData; without
MajorVersion in the message it is refused, as a new MajorVersion changes the
MinorVersion too.

## Chunked NetworkMessages

A UADP DataSetMessage that does not fit the `MaxNetworkMessageSize` of its
writer group (or, if 0, the transport's largest message: 65507 bytes for UDP
over IPv4) is sent as chunks (Part 14 §7.2.4.4.4). Each chunk is a
NetworkMessage of its own with the headers of the message, its own
GroupHeader sequence and NetworkMessage numbers, and, in a secured group, its
own security header, nonce and signature. Several DataSetMessages are first
split across NetworkMessages; only a single one that is still too large is
chunked. The JSON mapping has no chunks: an oversized JSON message is an
encoding error, as is a `MaxNetworkMessageSize` too small for any chunk data.

Subscribers reassemble the chunks per publisher, writer group, DataSetWriter,
security mode, SecurityGroup whose keys verified the chunk, SecurityTokenId and
MessageSequenceNumber. Chunks are attacker-controlled
input, so the reassembly is strict and bounded; set the limits with
`pubsub.WithChunkReassembly(uadp.ReassemblerOptions{...})`, per connection:

| Limit | Default |
|-------|---------|
| `MaxMessageSize`: largest reassembled message (TotalSize) | 2 MiB |
| `MaxChunks`: chunks of one message | 8192 |
| `MaxPendingMessages` / `MaxPendingBytes`: incomplete messages | 512 / 32 MiB |
| `MaxPublisherMessages` / `MaxPublisherBytes`: incomplete messages of one PublisherId | 64 / 8 MiB |
| `Timeout`: wait for the missing chunks of a message | 5 s |

Every chunk is charged with its size plus 64 bytes, and the first chunk of a
message also with its String PublisherId, String RequestorId and
CorrelationData, which the message keeps until it is complete, dropped or
expired. The decoder takes a String PublisherId and a CorrelationData of at
most 4096 bytes, as it does a ResponseAddress and a String RequestorId; the
JSON mapping bounds the CorrelationData, a String PublisherId and a String
RequestorId the same way (`jsonmsg.MaxCorrelationData`). A chunk that lies outside
its message, overlaps or repeats one already received, disagrees with the
TotalSize or the chunk size of its message, or does not fit the limits is
rejected. Chunks that cannot be of one message discard the message: a chunk
for an offset already received with other data, and chunks whose GroupHeader
SequenceNumber or NetworkMessageNumber (when the chunks carry them) are
neither the same in every chunk nor advance by one per chunk, as go-opcua and
the .NET stack send them. When a limit is reached the oldest incomplete message of the same
publisher, then the oldest overall, is dropped. The connection counters
`ChunksReceived`, `ChunkedMessagesReceived` and `ChunksDiscarded` (rejected
chunks and the chunks of dropped or expired messages) show what happened;
writer groups count `ChunksSent`.

## UADP discovery

Datagram connections (UDP) exchange discovery probes and announcements
(Part 14 §7.2.4.6), in the spec layout or the one of the OPC Foundation .NET
stack (`message.DiscoveryLayoutDotNet`).

A probe and an announcement, the chunks of one included, have a SecurityHeader
also without security: the security bit "shall be true" and "the actual security
settings for the NetworkMessage are indicated by the SecurityHeader"
(§7.2.4.6.3, §7.2.4.6.12.1). Without security its SecurityFlags, SecurityTokenId
and NonceLength are 0 (§7.2.4.4.2 Table 154), and there is no signature. The .NET
layout has none without security. Received messages without the header are
accepted as unsecured ones.

- **DiscoveryAddress.** That of the connection's
  `DatagramConnectionTransportDataType` or
  `DatagramConnectionTransport2DataType`. Without one a UDP connection has the
  default of Part 14 §7.3.2.1, `opc.udp://224.0.2.14:4840`: it joins that group
  (with the NetworkInterface of its Address), and takes discovery messages from
  it only. An error to open it is logged at debug level; the connection works
  without. A connection with a loopback IP address, whose messages stay on the
  host, has no default (library interpretation), nor has one of that group
  itself. `DiscoveryOptions.Disabled` opens none.
- **Publisher.** It listens for probes on its connection address when that is
  a multicast group or a broadcast address (a unicast address belongs to the subscriber), and on the
  DiscoveryAddress of the connection. It answers PublisherEndpoints
  (with `DiscoveryOptions.Endpoints`, Bad_NotSupported without),
  DataSetMetaData, DataSetWriter configuration, WriterGroup configuration,
  PubSubConnection and FindApplications probes (with
  `DiscoveryOptions.Application`, the state of the runtime without). The
  DataSetMetaData and writer configuration announcements go to the connection
  address or the Address of the writer group, where the subscribers listen,
  secured like the writer group they
  describe; the others go to the DiscoveryAddress. One that is the default goes
  where the probe came from: there or to the multicast or broadcast connection
  address; what is announced without a probe goes to the latter if there is one. Announcements larger than
  the `DiscoveryMaxMessageSize` (4096 bytes for UDP if 0, §7.3.2.1) are chunked. With a `DiscoveryAnnounceRate`
  (`DatagramWriterGroupTransport2DataType`, or the connection's
  `DatagramConnectionTransport2DataType`) the DataSetMetaData of the writers and
  the DataSetWriter configuration of the group are also announced at that
  interval (seconds), the DataSetMetaData as before for MQTT on the
  MetaDataQueueName.
- **Changes.** What is added to or removed from a running runtime is announced
  without a probe, in the next PublishingInterval and before its data: the
  DataSetMetaData of an added DataSetWriter (§7.2.4.6.4), the DataSetWriter
  configuration of those added and removed, the latter with the status
  Bad_NotFound (§7.2.4.6.9), and the ActionMetaData of an added Action writer
  (§7.2.4.6.11). "shall" there has precedence over the DiscoveryAnnounceRate of
  0, by which announcements "are only sent as response to discovery probe
  messages" (§6.4.1.3.7): the rate is for the cyclic ones. A group with the
  PublishingInterval 0 (Actions only) announces no configuration.
  `DiscoveryOptions.Disabled` turns all of it off.
- **Rate limits.** A probe cannot make a publisher flood the network: the same
  announcement (kind and writer or group) is sent at most once every
  `MinInterval` (default 500 ms, §7.2.4.6.12.2), and all announcements in
  answer to probes together at most `Rate` per second in bursts of `Burst`
  (default 20 and 20) per connection. What is over the limit is announced later,
  once; duplicate probes meanwhile are discarded, and probes for other
  DataSetWriters of the group join the DataSetWriter configuration that waits
  ("one aggregated discovery announcement"). Probes not answered at once are
  counted as `DiscoveryRequestsIgnored`.
- **Subscriber.** A UADP reader with a PublisherId and DataSetWriterId but no
  DataSetMetaData, or whose DataSetMetaData has another MajorVersion than the
  messages it receives, probes for it after a random delay of 100 to 500 ms,
  on the DiscoveryAddress, once it receives messages. The probes alternate
  between the default DiscoveryAddress and a multicast or broadcast connection
  address, where publishers of earlier versions of this library, and others
  without a DiscoveryAddress, listen. A DataSetMetaData with fields and no ConfigurationVersion is for every
  version: announced DataSetMetaData replace it if they have other fields. A
  reader with a GroupVersion probes for the DataSetWriter configuration, too, when
  its messages have another one, see "Distribution and fixed layout". It does not probe
  while another subscriber's probe for the same writer is recent, and repeats
  the probe at an interval doubling from 500 ms to `MaxProbeInterval`
  (default 8 s) until the announcement arrives. A DataSetMetaData announcement with
  a Bad status denies it: the reader asks again when its messages have the next
  version. A DataSetWriter configuration that
  is denied, or without a usable layout, is not asked for again until the messages
  have the next GroupVersion. Announcements are taken with the security the reader
  requires of its messages; they have no replay protection, which Part 14
  §7.2.4.4.3.2 has for DataSetMessages.
- **PubSubConnections.** `DiscoverConnections` asks a Publisher for its
  PubSubConnections, filtered by TransportProfileUri, and with their WriterGroups
  and DataSetWriters if wanted (§7.2.4.6.12.4 Table 182), and returns the
  `PubSubConnectionDataType`s it announces (§7.2.4.6.8):

  ```go
  conns, err := subscriber.DiscoverConnections(ctx, pubsub.ConnectionProbe{
      Connection: "sub", PublisherID: uint16(5), IncludeWriterGroups: true,
  })
  ```

  The probe follows the rules of those of the readers: a random delay, none while
  the probe of another subscriber that asks for as much is recent, and a doubling
  interval. The announcements of the `MinInterval` after the first one, or of twice
  the `MinInterval` if that has no WriterGroups as a cyclic one (16 at
  most), are merged by the Name of the PubSubConnection. ReaderGroups and
  properties, which §7.2.4.6.8 excludes, are removed. `SecurityMode` and
  `SecurityGroupID` set the least security an announcement needs; which keys one
  has is not in Part 14, and a Publisher of this library sends it unsecured. Chunks
  have the limits of `WithChunkReassembly`. The result is data from the network:
  the runtime configures no component, opens no address and changes no security
  by it, and its readers do not use it, which no clause asks for. What the
  ConformanceUnit PubSub Parameters Discovery Extended asks for is the DataTypes
  "for extended Discovery messages". The PublisherID of the probe may be the default
  PublisherId of the application, which the announcement has, or that of one of its
  PubSubConnections, which "are known from the payload" (§7.2.4.6.2).
- **Announcements of the application.** The OPC UA Application information,
  Publisher endpoint and PubSubConnection announcements have the default PublisherId
  of the application (§7.2.4.6.2) and its SequenceNumbers (Table 168). It is the one
  set with `pubsub.WithDefaultPublisherID`, that of the server (see ReserveIds above),
  or one the runtime creates, with the MAC address of a network interface (§6.2.7.1).
  They answer a probe that names it, a PublisherId of one of the connections below,
  or none, and a probe in the .NET layout; what is below the PubSubConnection has the
  PublisherId of the connection. They are sent once for a probe, whichever of the
  connections that share a discovery address receives it, and a delayed one by
  another connection if its own stopped; the MinInterval lasts when the connection
  that sent them is removed. `DiscoveryOptions.Endpoints` and `Application` are called
  one at a time, not under the lock of the runtime; `Close` waits for them. They are never secured: a WriterGroup's keys
  are not those of the application, and the messages and announcements of a
  WriterGroup keep its security.

  A PubSubConnection announcement has, of the "PubSubConnections configured in the OPC
  UA Application" (§7.2.4.6.8) with a TransportProfileUri of the probe (Table 182),
  those that run in the discovery domain it goes to: with the same transport,
  discovery address and network interface, whatever their own address. An interface
  that is not configured is that of the system, and not the same as a named one; two
  notations of an interface (its name and its IP address) are different domains. This
  is a security policy of the library and not conformance, as Table 182 has "all
  PubSubConnections" returned without TransportProfileUris: nothing is told to
  another network. It has no ReaderGroups, properties, keys, credentials or
  SecurityKeyServices, and the SecurityMode and SecurityGroupId of each WriterGroup.
  The .NET layout, which has one PubSubConnection, has an announcement of each.
  Unsecured as it is, it is untrusted input: no Subscriber security depends on it.
- **Cyclic PubSubConnection announcements.** With a `DiscoveryAnnounceRate` in its
  `DatagramConnectionTransport2DataType`, "the interval in seconds used for cyclic
  sending of discovery announcement messages related to this connection"
  (§6.4.1.2.3), a running PubSubConnection is announced at that interval where the
  PubSubConnection announcements of the application go, as one of them and by a
  connection of the discovery domain with a PublisherId: without WriterGroups and
  what else is left out above. 0, the default, is none: "discovery announcement
  messages are only sent as response to discovery probe messages". It ends when the
  connection is disabled or removed, and `DiscoveryOptions.Disabled` turns it off.

  Part 14 does not say what different rates in one discovery domain mean for the
  announcement of the application. The interpretation of this library: each
  connection is announced at its own rate ("related to this connection"), in no
  announcement at the rate of another, and those that are due together are in one.
  Their intervals start with the runtime, so that the same rates are due together
  and a connection that is enabled or changed again and again is announced no more
  often; the first announcement comes within an interval. An announcement can so have
  some of the connections of the domain only, also one in the .NET layout, which has
  one; a probe is answered with all. The rate limits above hold: within the `MinInterval`
  of another PubSubConnection announcement of the domain one waits, and joins an
  answer that waits. `DiscoverConnections` takes none without WriterGroups for the
  answer to a probe it has not sent.

Set the options with `pubsub.WithDiscovery(pubsub.DiscoveryOptions{...})`;
`Disabled` turns discovery off. Limits: probes are sent and expected
unsecured (a secured probe is verified with the keys of the first secured
writer group); the .NET layout cannot carry WriterGroup and PubSubConnection
probe filters, nor its probe type 6, nor the Action announcements (types 6
and 7, spec layout only, see Actions); a unicast DiscoveryAddress is only good
for probes (the answers that go to it reach only the publisher's host).

## Actions

PubSub Actions (Part 14 §6.2.11.2 in 1.05) call a function of another
PubSub application: a Requestor sends an ActionRequest, a Responder
executes the Action target and answers with an ActionResponse. The
Responder is a DataSetWriter of a PublishedDataSet whose DataSetSource is a
PublishedAction, whose targets are Go handlers, or a PublishedActionMethod,
whose targets call Methods.

```go
calc := pubsub.PublishedActions("Calc",
    []pubsub.Field{{Name: "A", Type: ua.TypeIDInt32}, {Name: "B", Type: ua.TypeIDInt32}}, // request
    []pubsub.Field{{Name: "Sum", Type: ua.TypeIDInt32}},                                // response
    pubsub.ActionTargetOf(1, "Add"))

// Responder: the requests for writer 100 arrive on the request queue of
// its group (PublishingInterval 0 on a broker, Part 14 Table 85).
queue := pubsub.ActionRequestTopic("opcua", pubsub.MappingJSON, "responder-1", "Actions")
responder, _ := pubsub.New(pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{calc},
    pubsub.AttachWriterGroups(pubsub.MQTTConnection("Broker", "mqtt://broker:1883", "responder-1", pubsub.MappingJSON),
        pubsub.JSONWriterGroup("Actions", 1, 0, queue, pubsub.DataSetWriter("Calc", 100, "Calc")))),
    pubsub.WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
        return []*ua.Variant{ua.MustVariant(in[0].Value().(int32) + in[1].Value().(int32))}, ua.StatusGood
    }))

// Requestor: any running connection. Its PublisherId, or the default one, is the RequestorId.
requestor, _ := pubsub.New(pubsub.NewConfiguration(nil,
    pubsub.MQTTConnection("Broker", "mqtt://broker:1883", "requestor-7", pubsub.MappingJSON)))
res, err := requestor.CallAction(ctx, pubsub.ActionTarget{
    Connection: "Broker", PublisherID: "responder-1", DataSetWriterID: 100, ActionTargetID: 1,
    RequestAddress:  queue, // responses come on .../action-response/responder-1/Actions
    RequestMetaData: pubsub.MetaData("CalcRequest", pubsub.Field{Name: "A"}, pubsub.Field{Name: "B"}),
    Timeout:         5 * time.Second,
}, []*ua.Variant{ua.MustVariant(int32(2)), ua.MustVariant(int32(3))})
// err: the call failed (ErrActionTimeout wraps Bad_Timeout); res.Status: the result of the Action.
```

- **Method targets.** `pubsub.PublishedActionMethods(name, request,
  response, targets, methods)` makes a PublishedActionMethod (§6.2.3.10.4):
  target i calls `methods[i]` (`pubsub.ActionMethodOf(objectID, methodID)`)
  with the inputs of the request. A server (`server.WithPubSub`) calls the
  Methods of its address space, with the checks of the Call service
  (unknown Method: Bad_MethodInvalid, argument checks against
  InputArguments) but without a session: `MethodCallerFromContext` finds
  nothing, `pubsub.ActionInvocationFrom` tells the request. A standalone
  runtime calls them with `pubsub.WithActionMethodCaller`. A handler
  registered for a target takes precedence over its Method.
- **Addressing.** On a broker the requests go to the QueueName of the
  Responder's writer group (`ActionRequestTopic` gives the default
  `<prefix>/<encoding>/action-request/<responder>/<group>`), the responses to
  the ResponseAddress of the request or the matching `action-response` topic.
  A Responder answers at the `action-response` topic of its request queue
  (§7.3.4.7.10), and at another ResponseAddress only when
  `pubsub.WithActionResponseTopics` lists it: MQTT topic filters, or AMQP
  addresses. `WithActionResponseTopics("#")` takes any topic. Never one that its
  runtime publishes or takes requests at on that broker, nor one that begins with
  `$`. A request with another ResponseAddress is ignored and counted as rejected,
  before its Action runs. Part 14 lets a Requestor name any ResponseAddress
  (Table 204); this library does not let a request make a Responder publish with
  the Responder's rights where it was not configured to. Set the rights of the
  Responder at the broker as well.

  ```go
  // Requestors that name their own reply topics below replies/.
  ps, err := pubsub.New(cfg,
      pubsub.WithActionHandler("Calc", 1, handler),
      pubsub.WithActionResponseTopics("replies/+"))
  ```
  On UDP the requests go to the connection address of the Responder
  (`ActionTarget.RequestAddress`, default the Requestor's own address, e.g. a
  shared multicast group) and the responses to the ResponseAddress, which a
  Responder only accepts for the IP address the request came from or a multicast
  group. A host name is refused, which §7.3.2.3 would allow: to compare it with
  the sender it would have to be looked up, for anyone who can send a request, and
  could be another host when the response is sent. Without a ResponseAddress they go to the IP address and port the request
  came from (UDP unicast, §7.3.2.3), on multicast and broadcast to its own
  connection address. A Requestor whose connection has the Address of UDP unicast,
  `opc.udp://localhost[:port]` (or no host), and no `ActionTarget.ResponseAddress`
  sends the IP address the request leaves from with the port of its connection,
  as it does not receive on the port it sends from. A Responder takes `localhost`
  in a ResponseAddress only from a Requestor on its own host. The writer group of a
  Responder (and its Action writers) is PreOperational until its connection
  is subscribed to where the requests arrive (the request queue on a broker,
  after the SUBACK or attach): once it is Operational, requests are heard.
- **States (Tables 83, 84).** The Requestor sends the request with
  ActionState Executing and, on the Done response, acknowledges it with Idle.
  With `ActionTarget.ResendInterval` (the PublishingInterval of the Responder,
  for datagram transports) it resends the request while it hears nothing and
  the Idle until the Responder confirms it. The Responder executes a request
  once per RequestorId, CorrelationData (16 random bytes per call), RequestId
  and writer; a repeated request is answered with the current state.
  While running it sends Executing, and it repeats Done until the
  acknowledgement or the end of the TimeoutHint, every PublishingInterval of
  a datagram group. A handler still running at the end of the TimeoutHint is
  cancelled and the request answered Done with Bad_Timeout; the exchange
  counts toward `MaxConcurrent` until the handler returns. Ended exchanges
  are remembered for 5 seconds, so that late copies of their requests are
  answered and not executed again.
- **Results.** Missing or surplus inputs are answered with
  Bad_ArgumentsMissing / Bad_TooManyArguments, inputs of another built-in type
  than the request DataSetMetaData with Bad_TypeMismatch, targets without
  handler with Bad_NotImplemented, a handler that panics or ends its goroutine
  (`runtime.Goexit`) with Bad_InternalError.
  The handler's context ends with the TimeoutHint; `ActionInvocationFrom(ctx)`
  tells which request it serves.
- **Limits.** `pubsub.WithActionOptions(pubsub.ActionOptions{...})`:
  `MaxConcurrent` exchanges per connection (default 64; more are answered
  with Bad_TooManyOperations), `Rate`/`Burst` of new requests per connection
  (default 50/s, 50; more are dropped), `MaxTimeout` caps the TimeoutHint
  (default 60 s), `DefaultTimeout` of CallAction (10 s). At most 256 responses of
  a connection wait to be sent (a limit of this library): more are dropped and
  counted as SendErrors of the group. Requests that cannot
  be decoded, are for another Responder, writer or target, or lack the
  security of the writer group get no response (§6.2.11.2.2): the Requestor
  times out.
- **Security.** UADP action messages are signed and encrypted like data
  messages: the Responder requires the SecurityMode and SecurityGroup of its
  writer group and answers with them, the Requestor sets them in the
  ActionTarget. The JSON mapping has no message security.
- **Discovery.** A Responder announces the ActionMetaData of its Action
  writers (targets, request and response DataSetMetaData, Methods; UADP
  announcement 7, JSON `ua-action-metadata`) without a probe when their
  group becomes Operational: on a broker retained on the writer's
  MetaDataQueueName (`pubsub.SetWriterQueue(w, "", pubsub.ActionMetaDataTopic(...))`),
  with the ActionResponder configuration of the connection (announcement 6,
  `ua-action-responder`) retained on `<prefix>/<encoding>/action-responder/<responder>`
  when the request queue has the default form; on a datagram transport on
  the discovery channel (the configured DiscoveryAddress, a shared address, or
  the default DiscoveryAddress), again every
  DiscoveryAnnounceRate. It answers a DataSetMetaData probe for an Action
  writer with the ActionMetaData and a PubSubConnections probe also with
  the ActionResponder. A Requestor gets it with
  `md, err := requestor.DiscoverAction(ctx, target)` (on a broker with
  `target.MetaDataAddress`, on a datagram transport by probing its
  discovery channel; secured like the writer group) and calls with
  `requestor.CallAction(ctx, md.Apply(target), inputs)`. The request and
  response DataSetMetaData share Name and ConfigurationVersion (Table 177).
- **Chunks.** A UADP request larger than `ActionTarget.MaxNetworkMessageSize`
  (default the limit of the transport) and a response larger than the
  MaxNetworkMessageSize of the Responder's writer group go as chunks
  (Part 14 §7.2.4.4.4), each with the ActionHeader; the receiver
  reassembles them with the limits of `WithChunkReassembly`, keeping the
  chunks of different Requestors and requests apart. JSON action messages
  cannot be chunked: a larger request fails.
- **Counters.** ActionRequestsSent, ActionRequestsReceived,
  ActionRequestsRejected, ActionResponsesSent, ActionResponsesReceived and
  ActionTimeouts in `Status(id).Counters` (writers count what they serve,
  connections what they request or reject).

A client adds a PublishedAction to a server with the PubSubConfiguration file
(see [Configure a remote server](#configure-a-remote-server)).

Not supported: the MQTT 5.0 ResponseTopic / CorrelationData properties
(the addresses travel in the ActionHeader). The server shows a PublishedAction as a PublishedDataSetType
object: the nodeset has no PublishedActionType.

## Interoperating with open62541

- UADP PublisherIds are matched with the same integer width: configure the
  same type (e.g. UInt16) on both sides.
- open62541 1.5.11's JSON subscriber accepts only key frames and sequence
  numbers up to 65535 (go-opcua wraps JSON sequence numbers at 16 bits), and
  takes a Variant by its UaType: leave FieldEncoding2 in the
  JsonDataSetMessageContentMask of the writer unset, or set FieldEncoding1 too.
- open62541's MQTT client uses QoS 0, no TLS, and messages must stay small
  (about 1000 bytes).
- open62541 publishes delta frames even with KeyFrameCount 1 and discards
  them as a subscriber; it has no events, chunking or discovery messages.
- Its GetSecurityKeys returns a wrong TimeToNextKey (0 or negative); go-opcua's
  key rings treat a non-positive TimeToNextKey as KeyLifetime.
- Over Ethernet, open62541 sends no VLAN tag for VID 0 (go-opcua sends a
  priority tag) and only accepts MAC addresses (no host names), like
  go-opcua.

## Interoperating with UA-.NETStandard

- Its MQTT publisher needs MQTT 5.0 (Opc.Ua.PubSub.Mqtt sets the MQTT 5 content
  type on every publication); its subscriber works with 3.1.1 too.
- Its UDP transport sends with TTL 1 unless configured, which also limits
  unicast to the local network.
- Chunked NetworkMessages and UADP discovery use the .NET 2.x layout, which
  go-opcua sends and recognises; .NET answers DataSetMetaData and
  DataSetWriterConfiguration probes only.
- Its UADP encoder writes an empty String with length 0 (go-opcua: the null
  String) and always sets MessageIsValid; its JSON encoder leaves out the
  `UaType` that the DataSetMetaData implies, which go-opcua decodes with the
  reader's metadata.
- No Security Key Service (static keys only), no PublishSubscribe information
  model, no Ethernet or AMQP.
