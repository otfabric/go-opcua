# Examples

Two kinds of examples show how the library is used:

- **Programs**, in this directory. They are for a terminal, and have flags.
- **Example functions**, in the test files of the packages. `go test` runs them
  and compares their output, and pkg.go.dev shows them next to the function or
  the type.

## Running the programs

Create the certificates of a client and a server once, start a server, and run a
client:

```bash
go run ./examples/pki                        # writes pki/
go run ./examples/quickstart/server          # or another server of the list
go run ./examples/read -node i=2258          # in a second terminal
```

Clients and servers sign and encrypt. The flags `-cert`, `-key` and `-trust` name
other files than those of `pki/`, and `-endpoint` another server: put its
certificate in a file for `-trust`, and `pki/client.pem` in its trust list.
`-user` takes the password from `OPCUA_PASSWORD` or the terminal. `-insecure`
connects without security, which is for a test on one machine only. The flags are
those of [`internal/setup`](internal/setup/setup.go); the programs of
[`quickstart`](quickstart) have the same calls without it.

These programs have no security, and say so when they start or in their
documentation: `uafx/*`, `pubsub/publisher` and `pubsub/subscriber`.

`crypto`, `server_test` and `server/server.go` are deprecated: they have flags of
their own, and the programs they name replace them.

## Connect

| Topic | Example |
|---|---|
| Secured client and server, from nothing | [`quickstart/client`](quickstart/client/main.go), [`quickstart/server`](quickstart/server/main.go), [`pki`](pki/main.go); `Example_secure` |
| Endpoints of a server, choice of policy and mode, user name, user certificate | [`security`](security/security.go), [`endpoints`](endpoints/endpoints.go); `ExampleAuthUsername` |
| Server with several policies, modes and kinds of users | `server.ExampleEnableSecurity` |
| Trust list with CA certificates and revocation lists | `ExampleTrustList`, `server.ExampleWithClientTrustList` |
| Issued tokens (JWT) | `ExampleAuthIssuedTokenSource` |
| Discovery: FindServers, FindServersOnNetwork, LDS | [`discovery`](discovery/discovery.go); `server.ExampleWithLocalDiscoveryServer` |
| Reconnection and connection states | [`reconnect`](reconnect/reconnect.go); `ExampleAutoReconnect` |
| A session moves to another channel: DetachSession, Dial, ActivateSession | `ExampleClient_DetachSession` |
| Reverse connect | `ExampleReverseConnectListener` |
| OPC UA JSON over HTTPS and WebSocket | `server.ExampleEnableUAJSON` |
| Retries, metrics, logging | [`metrics`](metrics/metrics.go); `ExampleWithMetrics` |

## Client

| Topic | Example |
|---|---|
| Read one value, many values, a subtree | [`read`](read/read.go), [`readmulti`](readmulti/readmulti.go), [`regread`](regread/regread.go); `ExampleClient_ReadValues` |
| Write | [`write`](write/write.go); `ExampleClient_WriteNodeValue` |
| Browse, paths, the Attributes of a node | [`browse`](browse/browse.go), [`translate`](translate/translate.go), [`node-summary`](node-summary/node-summary.go), [`accesslevel`](accesslevel/accesslevel.go); `ExampleNode_Walk`, `ExampleClient_NodeFromPath` |
| Methods | [`method`](method/method.go); `ExampleClient_CallMethod` |
| Subscriptions, deadband, triggering | [`subscribe`](subscribe/subscribe.go), [`monitor`](monitor/monitor.go), [`trigger`](trigger/trigger.go); `ExampleClient_NewSubscription`, `ExampleSubscriptionBuilder_DeliveryQueue`, `ExampleClient_WatchValues`, `monitor.ExampleNodeMonitor_ChanSubscribe` |
| Events, alarms, acknowledgement | [`subscribe -event`](subscribe/subscribe.go); `ExampleSubscriptionBuilder_MonitorEvents`, `ExampleClient_Acknowledge` |
| History: raw, processed, annotations, events | [`history-read`](history-read/history-read.go), [`history-read-simple`](history-read-simple/history-read-simple.go); `ExampleClient_ReadHistoryAll`, `ExampleClient_HistoryReadProcessed`, `ExampleClient_UpdateAnnotations`, `ExampleClient_ReadEventHistory` |
| Structures: registered types, types read from the server | [`udt`](udt/udt.go); `ExampleDynamicTypeDecoding` |
| Server status, namespaces, time | [`serverstatus`](serverstatus/serverstatus.go), [`datetime`](datetime/datetime.go) |
| Files | `filetransfer.Example` |
| Nodes: AddNodes, DeleteNodes | `ExampleClient_AddNodes` |
| Query: the values of all nodes of a type | `ExampleClient_QueryFirst` |
| NodeIds, Variants, StatusCodes, the JSON and XML encodings | `ua.ExampleParseNodeID`, `ua.ExampleNewVariant`, `ua.ExampleStatusCode`, `ua.ExampleEncodeJSON`, `ua.ExampleEncodeXML` |

## Server

| Topic | Example |
|---|---|
| Variables of a NodeNameSpace, access levels | [`server/node_server`](server/node_server/server.go); `server.ExampleNode_SetValueFunc` |
| Variables of a Go map | [`server/map_server`](server/map_server/server.go) |
| NodeSet2 documents | [`server/NodeSet2_server`](server/NodeSet2_server/server.go); `server.ExampleServer_ImportNodeSetXML` |
| Methods | [`server/method_server`](server/method_server/server.go) |
| Roles and permissions | `server.ExampleWithRoleMapper`, `server.ExampleNode_SetAttribute_rolePermissions`, `server.ExampleServer_SetNamespaceDefaults`, `rolemgmt.Example` |
| Sessions: who connects | `server.ExampleWithSessionObserver` |
| Security events: what was refused | `server.ExampleWithSecurityObserver` |
| Files | `filetransfer.Example` |
| Certificates from a GDS (pull), certificates given by a manager (push) | [`gds-pull`](gds-pull/main.go); `gds.Example_push` |

## PubSub

| Topic | Example |
|---|---|
| Publisher and subscriber without an OPC UA server | [`pubsub/publisher`](pubsub/publisher/publisher.go), [`pubsub/subscriber`](pubsub/subscriber/subscriber.go) |
| PubSub of a server, with its information model | [`pubsub/server`](pubsub/server/server.go) |
| Signed and encrypted messages, Security Key Service | `pubsub.ExampleSecure`, `sks.ExampleNewKeySource` |
| MQTT over TLS | `pubsub.ExampleMQTTConnection` |
| Checking a configuration, recovering a stored one | `pubsub.ExampleValidate`, `pubsubstore.Example_recovery` |

## UAFX

| Topic | Example |
|---|---|
| AutomationComponent | [`uafx/server`](uafx/server/main.go) |
| ConnectionManager | [`uafx/cm`](uafx/cm/main.go) |
| Report of the model of a server | [`uafx/inspect`](uafx/inspect/main.go) |
