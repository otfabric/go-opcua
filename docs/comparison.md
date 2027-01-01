# Comparison with other OPC UA stacks

go-opcua is tested against seven other implementations in every applicable
client/server direction ([interop evidence](../README.md#interop-evidence)):
[open62541](https://github.com/open62541/open62541) (C),
[Eclipse Milo](https://github.com/eclipse-milo/milo) (Java),
[async-opcua](https://github.com/freeopcua/async-opcua) (Rust), the OPC
Foundation [UA-.NETStandard](https://github.com/OPCFoundation/UA-.NETStandard)
reference stack (C#), [node-opcua](https://github.com/node-opcua/node-opcua)
(TypeScript), [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio)
(Python, `asyncua`) and [awcullen/opcua](https://github.com/awcullen/opcua)
(Go). Each runs as a container from
[opcua-interop](https://github.com/otfabric/opcua-interop). The table shows
where the stacks differ, so that you can pick the right one for your project.

## Features

| Capability | go-opcua | open62541 | Milo | async-opcua | UA-.NETStandard | node-opcua | asyncua | awcullen/opcua |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Version tested | main | 1.5.11 | 1.2.0 | 0.20.1 | 2.0.4 | 2.198.5 | 3.0.1 | 1.5.0 |
| Language | Go | C (C99) | Java 17+ | Rust | C# (.NET) | TypeScript (Node.js) | Python 3 | Go |
| License | MIT | MPL-2.0 | EPL-2.0 | MPL-2.0 | GPL-2.0 or OPC Foundation RCL | MIT | LGPL-3.0 | MIT |
| Client and server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| UA-TCP, OPC UA Binary | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| HTTPS / WebSockets transport (`opc.https`, `opc.wss`) | ✅ client and server | — (libwebsockets provider on master only) | incubating client transports, unpublished | — | ✅ | `opc.wss` in the client package for browsers | — | — |
| UA JSON over HTTPS / WebSockets (`https-uajson`, `wss-uajson`) | ✅ client and server | — | — (binary codecs only) | — | ✅ (security mode None) | — | — | — |
| Reverse connect (ReverseHello) ¹ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| RSA security policies (Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss; Basic128Rsa15 and Basic256 for legacy peers, opt in) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| ECC security policies ² | ✅ nistP256/384, brainpoolP256r1/P384r1, nistP256_AesGcm, nistP256_ChaChaPoly, curve25519, curve448 | ✅ (OpenSSL) | AesGcm and ChaChaPoly policies only | — | ✅ | experimental | — | — |
| User identity: anonymous, username, X.509 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| User identity: issued token | ✅ carried to the application | ✅ | server side | · | ✅ | · | · | client side |
| Discovery: FindServers, GetEndpoints, RegisterServer2 as registrant | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ ³ | ✅ | FindServers and GetEndpoints; no registrant |
| Local Discovery Server, mDNS (LDS-ME, FindServersOnNetwork) | ✅ built in | ✅ | — | — | separate LDS server with mDNS | separate discovery server | registry only, no mDNS | — |
| Attribute, View, Method service sets, RegisterNodes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ ⁴ | ✅ |
| NodeManagement served (AddNodes, DeleteNodes, references) | ✅ | ✅ | delegated to the application ⁵ | ✅ | ✅ | — | Admin role only | — |
| Query (QueryFirst, QueryNext) | ✅ client and server | client request only | — | delegated to node managers | — | — | — | — |
| Subscriptions: data change, Republish, TransferSubscriptions | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ ⁴ | ✅; server without TransferSubscriptions |
| DataChangeFilter (deadband, trigger), sampling interval ⁶ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | client; server partial ⁴ | ✅; server without percent deadband ⁹ |
| Events: emission, SelectClauses, WhereClause | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅; server WhereClause: Equals and OfType only |
| Alarms & Conditions (Part 9) | ✅ conditions, acknowledge, confirm, shelving, limit alarms, ConditionRefresh, v1.05 suppress / silence / out-of-service / latch methods, dialogs, branches, alarm groups, audit events, OnDelay / OffDelay, re-alarm, AudibleSound, FirstInGroup, AlarmMetrics | experimental | ✅ conditions, acknowledge, confirm, shelving, branches | · | ✅ | ✅ | · | client requests only |
| HistoryRead raw with a built-in store | ✅ | ✅ | delegated ⁵ | delegated | delegated | ✅ | ✅ | delegated |
| HistoryRead modified / at-time / processed, HistoryUpdate | ✅ built-in historian, pluggable provider | raw and update; rest via backend plugin | delegated ⁵ | delegated | delegated | raw only | raw and events | reads delegated; no HistoryUpdate |
| Historical events: HistoryRead events, HistoryUpdate events | ✅ built-in historian (filters, continuation points, insert / replace / update / delete), pluggable provider | read and delete via backend plugin, no default store; no UpdateEventDetails | delegated ⁵ | delegated | ✅ built-in historian | — | read only: no WhereClause, no continuation points | reads delegated; no HistoryUpdate |
| Server diagnostics (ServerDiagnostics, DiagnosticInfo) | ✅ summary, session objects, ReturnDiagnostics | ✅ | — | off by default | ✅ | ✅ | off by default | partial ⁹ |
| PubSub (Part 14) ⁷ | ✅ UADP and JSON over UDP, Ethernet, MQTT 3.1.1 / 5.0 and AMQP 1.0, security, SKS | ✅ UDP, Ethernet, MQTT | — | — | ✅ UDP, Ethernet, MQTT, Kafka | commercial add-on | UADP over UDP, JSON over MQTT | — |
| JSON / XML data encoding of values ⁸ | ✅ JSON 1.05 Compact and Verbose, 1.04; XML | ✅ JSON; XML for built-in types | ✅ JSON Compact and Verbose; XML | JSON 1.04 form; NodeSet2 XML | ✅ JSON Compact and Verbose; XML | JSON | JSON; NodeSet2 XML | — |
| NodeSet2 XML import at run time | ✅ | ✅ loader, plus build-time compiler | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| Custom structured DataTypes | registered Go types; client decodes dynamically (opt in) | generated or runtime descriptions | decoded dynamically | generated | decoded dynamically | decoded dynamically | decoded dynamically | registered Go types |
| GDS / certificate management (Part 12) | push: server and client (`gds`); pull: GDS and client (`gds/gdsserver`, `gds.PullClient`) | push (build option) | pull client | — | ✅ push and pull | push | — | — |
| Automatic reconnect with subscription recovery | ✅ | reconnect; application re-creates subscriptions | ✅ | ✅ | ✅ | ✅ | application reconnects | — |
| Cancellation and deadlines per call | ✅ `context.Context` | timeouts | futures, timeouts | async, timeouts | `CancellationToken` | promises, timeouts | asyncio, timeouts | ✅ `context.Context` |
| Native dependencies | none (pure Go, no cgo) | mbedTLS or OpenSSL for encryption | JVM; Netty, Bouncy Castle | none (pure Rust, RustCrypto) | .NET runtime | Node.js (OpenSSL) | CPython, `cryptography` (OpenSSL) | none (pure Go) |
| Runs without an OS / on microcontrollers | — | ✅ | — | — | — | — | — | — |
| OPC Foundation certification | — | ✅ example server, Standard Server 2017 profile (v1.4) | — | — | reference implementation | — | — | — |

✅ = available · — = not available · · = not documented or not verified here.
"Delegated" means the server SDK routes the service to the application and has
no built-in implementation. The peer columns describe the stacks at the
versions above, from their public sources, documentation and adapter behaviour
as of December 2026; what the interop suite has shown is in the [interop evidence](../README.md#interop-evidence).
If you spot an inaccuracy, please
[open an issue](https://github.com/otfabric/go-opcua/issues) and we will
correct it.

¹ Part 6 §7.1.3: the server opens the connection to a listening client and
announces itself with ReverseHello (`server.WithReverseConnect`,
`opcua.ReverseConnect`). Verified against open62541, async-opcua,
node-opcua and awcullen/opcua in both directions, and against the asyncua
server; the UA-.NETStandard adapter does not wire it, nor the asyncua adapter
the client of asyncua.

² go-opcua follows open62541 1.5.11 where it and Part 6 1.05.07 differ (see
[Security](security.md)); the suite tests all
curves with open62541, and the two policies of nistP256 that name their cipher
with Eclipse Milo. UA-.NETStandard 2.0.4 refuses ECC certificates from the RSA
test CA, and the node-opcua adapter offers the RSA policies only. The Brainpool curves come from a pure Go implementation that is not
constant time; see [Security](security.md#brainpool-and-curve448).

³ node-opcua registers only with a discovery server that has a certificate,
and reports success when the registration failed.

⁴ asyncua 3.0.1 does not apply TimestampsToReturn, the sampling interval, the
IndexRange of a monitored item or a percent deadband. See
[Interop gaps](interop-gaps.md).

⁵ Milo's server SDK routes these service sets to the application's
`AddressSpace`; in the reference server used for the interop tests, AddNodes
returns `BadNotSupported`.

⁶ The go-opcua server applies all three triggers, absolute deadband on
numeric scalars and arrays, and percent deadband on variables with an
`EURange` property; it also honours the sampling interval and the
`IndexRange` of a monitored item.

⁷ Publisher and subscriber, standalone (`pubsub.New`) or in the server
(`server.WithPubSub`); UADP with Variant, DataValue and RawData fields, delta
frames, keep-alive and events; JSON `ua-data`, `ua-metadata`, `ua-status`;
PubSub-Aes128/256-CTR with keys from a static key ring, a Security Key Service
or SetSecurityKeys push; remote configuration with `pubsub/remote`; chunked
NetworkMessages, UADP discovery and the diagnostics objects. Transports: UDP
unicast and multicast, raw Ethernet (Linux, macOS, FreeBSD; no TSN
scheduling), MQTT 3.1.1 and 5.0, AMQP 1.0; PubSub Actions (request / response)
with Go handlers.
Interoperability-tested in both directions against open62541 (UDP,
multicast, Ethernet, MQTT 3.1.1 and 5.0, SKS) and UA-.NETStandard (UDP, MQTT
3.1.1 and 5.0, message security, chunked NetworkMessages, UADP discovery);
the AMQP transport is tested through RabbitMQ 4 and ActiveMQ Artemis. See
[PubSub](pubsub.md).

⁸ An encoding of values (`ua.EncodeJSON`, `ua.EncodeXML`), not a transport.
Verified live in both directions against open62541, Milo and
UA-.NETStandard, and against a recorded open62541 corpus. See
[JSON and XML Data Encodings](encodings.md).

⁹ The awcullen/opcua server accepts a percent deadband without applying it. A
Read of its ServerDiagnosticsSummary structure returns no value; the counters
can be read one by one. See [Interop gaps](interop-gaps.md).

## Which one to choose

**Choose go-opcua if** you write Go and want client and server in one
library with no cgo and a permissive license, `context` control on every
call, reconnect with subscription recovery, retries and observability built
in, and a server that includes discovery, history and query out of the box.

**Choose open62541 if** you need a C library for embedded or bare-metal
targets, time-scheduled PubSub over Ethernet (TSN), constant time Brainpool ECC security
policies (OpenSSL), or a stack with an OPC Foundation certified server profile.

**Choose Eclipse Milo if** you are on the JVM and want asynchronous client
and server SDKs with strong support for dynamically decoded custom data
types.

**Choose UA-.NETStandard if** you build on .NET and need the OPC Foundation
reference implementation.

**Choose async-opcua, node-opcua, asyncua or awcullen/opcua if** you work in Rust,
JavaScript / TypeScript, Python or Go; check the footnotes and
[Interop gaps and workarounds](interop-gaps.md) for the server behaviour
you rely on.
