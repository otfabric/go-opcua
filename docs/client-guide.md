# Client Development Guide

> Using the `github.com/otfabric/go-opcua` client to connect to OPC-UA servers.

---

## Client Service Support

| Service Set | Client Methods | Status |
|-------------|---------------|--------|
| **Discovery** | `GetEndpoints`, `FindServers`, `FindServersWithFilter`, `FindServersOnNetwork`, `FindServersOnNetworkWithFilter`, `RegisterServer`, `RegisterServer2`, `DiscoverServers`, `WatchServers`, `WatchEndpoints`, `NewNetworkBrowser` | Fully implemented |
| **Session** | Automatic via `Connect` / `Close`; `Cancel`, `Impersonate` | Fully implemented |
| **Attribute** | `Read`, `ReadValue`, `Write`, `WriteValue` | Fully implemented (`IndexRange`, `TimestampsToReturn`) |
| **Attribute (History)** | `HistoryReadRawModified`, `HistoryReadProcessed`, `HistoryReadAtTime`, `HistoryReadEvent`, `HistoryReleaseContinuationPoints`, `HistoryUpdateData`, `HistoryUpdateEvents`, `HistoryDeleteRawModified`, `HistoryDeleteAtTime`, `HistoryDeleteEvents`; Annotations: `HistoryReadAnnotations`, `HistoryUpdateStructureData`, `ReadAnnotations`, `UpdateAnnotations` | Fully implemented (server-dependent; go-opcua default `*Historian` covers raw/modified/at-time/processed and events + update/delete) |
| **Browse** | `Browse`, `BrowseNext` | Fully implemented (`ResultMask`, continuation release) |
| **View** | `RegisterNodes`, `UnregisterNodes` | Fully implemented |
| **Node Management** | `AddNodes`, `DeleteNodes`, `AddReferences`, `DeleteReferences` | Fully implemented |
| **Method** | `Call`, `CallMethod`; typed contracts of package `uamethod` | Fully implemented |
| **Files** (Part 20, over Method + Call) | package `filetransfer`: FileType (`Open`, `Read`, `Write`, `Position`, `SetPosition`, `Close`, `ReadAll`, `WriteAll`, `Info`, `io.Reader` / `io.Writer`) and FileDirectoryType (`Entries`, `CreateDirectory`, `CreateFile`, `Delete`, `MoveOrCopy`) | Implemented; see [Files](#files-part-20) |
| **Role management** (Part 18, over Method + Call, Read, Write) | package `rolemgmt`: RoleSet (`Roles`, `AddRole`, `RemoveRole`) and roles (`Config`, `AddIdentity`, `RemoveIdentity`, `AddApplication`, `RemoveApplication`, `AddEndpoint`, `RemoveEndpoint`, `SetApplicationsExclude`, `SetEndpointsExclude`) | Implemented; see [Role management](#role-management-opc-10000-18) |
| **Subscription** | `Subscribe`, `SubscriptionBuilder`, `SetPublishingMode`, `Republish`, `TransferSubscriptions`, `WatchValues` | Fully implemented; reconnect recovery via `WithSubscriptionRecoveryHandler`; Read instead on [servers without Subscriptions](#servers-without-subscriptions) |
| **Monitored Items** | `Monitor`, `ModifyMonitoredItems`, `Unmonitor`, `SetMonitoringMode`, `SetTriggering` | Fully implemented (exact queues / Overflow on go-opcua servers) |
| **Query** | `QueryFirst`, `QueryNext` | Fully implemented (server-dependent) |
| **Alarms & Conditions** (Part 9, over Method + Monitored Items) | `NewConditionEventFilter`, `ParseConditionEvent`, `Acknowledge`, `Confirm`, `AddComment`, `EnableCondition`, `DisableCondition`, `TimedShelve`, `OneShotShelve`, `Unshelve`, `ConditionRefresh`, `ConditionRefresh2`; of Part 9 1.05 `Suppress`, `Unsuppress`, `RemoveFromService`, `PlaceInService`, `Silence`, `Reset`, `Respond`, `GetGroupMemberships` and the `*2` variants; `ReadAlarmMetrics`, `ResetAlarmMetrics`; `NewAuditConditionEventFilter`, `ParseAuditConditionEvent` | Implemented; see [Alarms and Conditions](#alarms-and-conditions) |
| **Server diagnostics** (Part 5 §6.3.3, over Read / Write) | `ServerDiagnosticsSummary`, `ServerDiagnosticsEnabled`, `SetServerDiagnosticsEnabled`, `SessionDiagnostics`, `SessionSecurityDiagnostics`, `SessionDiagnosticsOf`, `SessionSecurityDiagnosticsOf`, `SubscriptionDiagnostics`, `SamplingIntervalDiagnostics`; `ReturnDiagnostics`, `*ServiceError` | Implemented; see [Server diagnostics](#server-diagnostics) |
| **Certificate management** (Part 12, over Method + Call) | package `gds`: push model (`gds.Client`: trust lists of every group, `CreateSigningRequest`, `UpdateCertificate`, `GetRejectedList`, `ApplyChanges`, `GetCertificates`, `CreateSelfSignedCertificate`, `DeleteCertificate`, `ResetToServerDefaults`, `TransactionDiagnostics`, ...); pull model (`gds.PullClient`: application directory, `StartSigningRequest`, `StartNewKeyPairRequest`, `FinishRequest`, trust lists, revocation, `Enroll`) | Implemented; see [push](#certificate-management-gds-push) and [pull](#certificate-management-gds-pull) |

For services not wrapped by a dedicated method, use `Client.Send(ctx, req, handler)` directly; the handler receives the `ua.Response`.

---

## Connecting

### Basic Connection

```go
package main

import (
    "context"
    "log"

    "github.com/otfabric/go-opcua"
    "github.com/otfabric/go-opcua/ua"
)

func main() {
    ctx := context.Background()

    c, err := opcua.NewClient("opc.tcp://localhost:4840",
        opcua.InsecureNoSecurity(), // a local test server; see docs/security.md
    )
    if err != nil {
        log.Fatal(err)
    }
    if err := c.Connect(ctx); err != nil {
        log.Fatal(err)
    }
    defer c.Close(ctx)

    // Use client...
}
```

### With Security

```go
endpoints, err := opcua.GetEndpoints(ctx, "opc.tcp://server:4840")
if err != nil {
    log.Fatal(err)
}
ep, err := opcua.SelectEndpoint(endpoints, "", ua.MessageSecurityModeSignAndEncrypt, cert)
if err != nil {
    log.Fatal(err)
}
c, err := opcua.NewClient("opc.tcp://server:4840",
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName),
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCert), // or TrustList, with revocation lists
    opcua.AuthUsername("user", "password"),
)
```

Four things make a secured connection: the endpoint (its policy, mode and server
certificate), the certificate and key of the client, the certificates the client trusts,
and a server that trusts the client. With `SecurityPolicy` and `SecurityMode` in place
of `SecurityFromEndpoint`, `RemoteCertificate` gives the certificate of the server.
`opcua.WithDefaultCertificate` creates the certificate of the client when there is none;
the [quick start](../README.md#quick-start) has a complete program.

The ECC policies (`ECC_nistP256`, `ECC_curve25519`, `ECC_brainpoolP256r1`,
`ECC_curve448`, ...) take an ECC certificate with `PrivateKeySigner` or
`PrivateKeyFile`; see the [Security Guide](security.md#ecc-security-policies).

### With Auto-Reconnection

```go
c, err := opcua.NewClient("opc.tcp://server:4840", append(opts, // as above
    opcua.AutoReconnect(true), // the default
    opcua.ReconnectInterval(5*time.Second),
)...)
```

A server that answers a Publish request with `Bad_SubscriptionIdInvalid` makes
the client recover its subscriptions (transfer, Republish, recreate). When the
server does so again before a Publish request succeeds, the fourth recovery in
a row waits 10 ms, and each further one twice as long, up to a second; the
first wait is logged at Warn. A Publish request that succeeds ends the series.

### Endpoint Discovery

Discover available endpoints before connecting:

```go
endpoints, err := opcua.GetEndpoints(ctx, "opc.tcp://server:4840")
if err != nil {
    log.Fatal(err)
}

// Select the best endpoint this client can use with its certificate (DER)
ep, err := opcua.SelectEndpoint(endpoints, "Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt, cert)
if err != nil {
    log.Fatal(err)
}

// Connect with auto-configured security
c, err := opcua.NewClient(ep.EndpointURL,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCert),
)
```

The `GetEndpoints` answer comes over a channel without security. Because `ep`
is one of its endpoints, CreateSession compares the whole answer with the
endpoints the server returns over the secure channel, and Connect fails with
`ua.StatusBadSecurityChecksFailed` when they differ. For an endpoint that is
a copy, give the list with `opcua.DiscoveredEndpoints(endpoints)`. See the
[security guide](security.md#auto-detection) for what is compared and for
`InsecureSkipDiscoveredEndpointsCheck`.

### HTTPS and WebSocket endpoints

Besides `opc.tcp`, the client dials `opc.wss://` (OPC UA Secure Conversation
over a TLS WebSocket, Part 6 §7.5) and `opc.https://` / `https://` (UA Binary
requests as HTTPS POSTs, Part 6 §7.4). The endpoint URL picks the transport;
everything else (sessions, subscriptions, reconnect, security policies) works
as over `opc.tcp`.

The TLS certificate of the server is checked against `TLSConfig` (its
`RootCAs`, or the system roots) and the host name of the URL. It is not the
application instance certificate: that one is still checked as usual for the
session.

```go
pool := x509.NewCertPool()
pool.AppendCertsFromPEM(caPEM)

c, err := opcua.NewClient("opc.wss://server:4843",
    opcua.SecurityMode(ua.MessageSecurityModeNone), // TLS protects the channel
    opcua.TLSConfig(&tls.Config{RootCAs: pool}),
)
```

Over HTTPS there is no secure channel: the security policy only decides how
the session nonces are signed, and `Publish` is a POST the server holds until
it has a notification. A server usually offers user names on the None
endpoints of HTTPS (TLS protects the password). To pick the endpoint of a
transport from a GetEndpoints result, use `SelectEndpointForTransport`:

```go
eps, _ := opcua.GetEndpoints(ctx, "opc.https://server:4843", opcua.TLSConfig(tlsCfg))
ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileHTTPS, "None", ua.MessageSecurityModeNone, nil)
```

`SelectEndpoint` prefers `opc.tcp` endpoints when the server offers any, and
the UA Binary endpoints over the UA JSON ones otherwise.
`HTTPClient` replaces the `*http.Client` of HTTPS endpoints (for a proxy, for
example); `opc.wss` connections are always direct (no HTTP proxy).

#### UA JSON (https-uajson, wss-uajson)

Both transports also have a UA JSON mapping, with a transport profile of its
own: every service message is a JSON message (Part 6 §5.4.9, compact form)
and there is no secure conversation. Over HTTPS (Part 6 §7.4.5, profile
`ua.TransportProfileHTTPSJSON`) each request is a POST with the Content-Type
`application/json`; over a WebSocket (Part 6 §7.5.2, profile
`ua.TransportProfileWSSJSON`) the client negotiates the sub-protocol
`opcua+uajson` and sends each request as one text message. The URL scheme does
not tell the mappings apart, so the client uses JSON only when the
`TransportProfile` option says so; `SecurityFromEndpoint` sets it from the
endpoint it is given:

```go
eps, _ := opcua.GetEndpoints(ctx, "opc.wss://server:4843", opcua.TLSConfig(tlsCfg))
ep, err := opcua.SelectEndpointForTransport(eps, ua.TransportProfileWSSJSON, "None", ua.MessageSecurityModeNone, nil)
c, _ := opcua.NewClient(ep.EndpointURL,
    opcua.TLSConfig(tlsCfg),
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), // selects wss-uajson
)
```

or explicitly with `opcua.TransportProfile(ua.TransportProfileHTTPSJSON)`. A
JSON profile whose scheme is not that of the URL fails `Connect` with
`errors.ErrInvalidEndpoint`.

- TLS is the only protection. A WebSocket cannot name a security policy, so
  wss-uajson is always None; over https-uajson the policy only decides how the
  session nonces are signed, as over https-uabinary.
- The client opens one WebSocket to a wss-uajson server, with the first
  request, and keeps the session on it, as on the TCP connection of a secure
  conversation (Part 4 §5.7.3.1 ties a session to its SecureChannel; Part 6
  §7.5 does not say whether an `opcua+uajson` WebSocket is one). Up to 64
  requests wait for their responses on it at the same time, and each response
  is matched to its request by the RequestHandle (Part 4 §7.33), so a Publish
  request waiting for a notification holds up no other request at a server
  that serves the requests of a WebSocket concurrently, as go-opcua's does. A
  server that serves them one after the other answers a request sent behind a
  waiting Publish only after that Publish (UA-.NETStandard 2.0.4,
  [interop gaps](interop-gaps.md)).
- A request given up, by its context or its timeout, keeps its RequestHandle
  until its response comes, so that the late response cannot answer a later
  request with the same handle. Requests that share a handle of
  `opcua.WithRequestHandle` are therefore sent one after the other over
  wss-uajson, and `Client.Cancel` reaches the one the server has; the others
  are sent when it is answered. When the WebSocket ends, the requests waiting on it fail as on a
  lost TCP connection and are not sent again; the client recovers with a new
  WebSocket and activates the session on it. A response that names no waiting
  request is dropped; one without a RequestHandle while several requests wait
  ends the WebSocket.
- NodeIds of other namespaces than 0 are written with their namespace URI
  (`nsu=`, Part 6 §5.4.2.10), from the namespace array the client reads after
  connecting.
- A message is limited to `uasc.MaxWebSocketJSONMessageSize`; a larger one
  ends the WebSocket with status 1009 (Part 6 §7.5.2).
- UA-.NETStandard 2.0.4 takes JSON over HTTPS only with the (non-standard)
  Content-Type `application/opcua+uajson`. To talk to it, set that one with
  `HTTPSJSONContentType`:

```go
c, _ := opcua.NewClient(url,
    opcua.TransportProfile(ua.TransportProfileHTTPSJSON),
    opcua.HTTPSJSONContentType(uasc.HTTPSJSONContentTypeLegacy) /* ... */)
```

### Reverse Connect

When the client cannot reach the server (the server sits behind a firewall
or NAT) but the server can reach the client, let the server open the
connection. With `ReverseConnect` the client listens instead of dialling; the
server connects, announces itself with a ReverseHello message, and from then
on the connection is used like any other (OPC UA Part 6 §7.1.3).

```go
c, _ := opcua.NewClient("opc.tcp://plc-17:4840", // the endpoint URL the server announces
    opcua.ReverseConnect("0.0.0.0:4841",         // where this client listens
        opcua.ReverseServerURI("urn:acme:plc-17")), // the server's ApplicationUri
    opcua.DialTimeout(60*time.Second),           // how long to wait for the server
)
if err := c.Connect(ctx); err != nil { // returns once the server has connected
    log.Fatal(err)
}
defer c.Close(ctx)
```

The server must be configured with the address the client listens on; for a
go-opcua server see `server.WithReverseConnect` in the
[server guide](server-guide.md#reverse-connect).

What the client checks, and what it does with it:

- **ServerUri**: with `ReverseServerURI` only the server announcing that
  ApplicationUri is accepted. Without it any server is.
- **EndpointUrl**: it must denote the endpoint URL given to `NewClient`
  (host names compare case-insensitively, the port defaults to 4840, a
  trailing slash is ignored). Create the client with `""` to accept whatever
  the server announces and use that. This is the usual choice when the
  server's own idea of its address means nothing on the client's network.
- A server that fails a check is answered with an Error message and
  disconnected; the client keeps waiting for the right one. If it gives up,
  the error wraps `errors.ErrReverseHelloRejected` and says what was refused.
- With a security mode other than None, the announced ServerUri must be the
  ApplicationUri of the server certificate the client is configured with.
  See [Security](security.md#reverse-connect).

Waiting is bounded by the context passed to `Connect` and by `DialTimeout`
(default 10 s). Servers retry a reverse connection at an interval (open62541:
every 15 s by default), so choose a timeout that covers it. With
`AutoReconnect` the client goes back to waiting after a connection loss and
restores the session and the subscriptions exactly as for an outgoing
connection. `Close` stops the listener.

`GetEndpoints`, `FindServers` and `FindServersOnNetwork` take the same option
and then run over a reverse connection too:

```go
reverse := opcua.ReverseConnect("0.0.0.0:4841", opcua.ReverseServerURI("urn:acme:plc-17"))
endpoints, err := opcua.GetEndpoints(ctx, "", reverse, opcua.DialTimeout(60*time.Second))
ep, err := opcua.SelectEndpoint(endpoints, "Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt, cert)
c, _ := opcua.NewClient("", reverse, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous) /* ... */)
```

#### One listener for several servers

A listener can be shared: create it once and give every client the ServerUri
of its server. Each incoming connection goes to the client that expects it; a
connection nobody is waiting for is kept until a client asks for it (servers
keep one idle connection open for that purpose).

```go
l, err := uacp.ListenReverse(ctx, "0.0.0.0:4841", &uacp.ReverseListenerConfig{
    // optional: admit only known servers
    Filter: func(rhe *uacp.ReverseHello) error {
        if !known[rhe.ServerURI] {
            return ua.StatusBadServerURIInvalid
        }
        return nil
    },
})
defer l.Close() // after the clients; Client.Close does not close a shared listener

a, _ := opcua.NewClient("", opcua.ReverseConnectListener(l, opcua.ReverseServerURI("urn:acme:plc-17")))
b, _ := opcua.NewClient("", opcua.ReverseConnectListener(l, opcua.ReverseServerURI("urn:acme:plc-18")))
```

`ReverseListenerConfig` also bounds what an unauthenticated peer can make the
listener hold: `HelloTimeout` (time to deliver the ReverseHello, default 10 s),
`MaxHandshakes` (connections that have not announced themselves yet, default
16) and `MaxPending` (announced connections waiting for a client, default 16).
Use `uacp.NewReverseListener` to wrap a TCP `net.Listener` of your own.

### Discovery servers

A Local Discovery Server (LDS) listens on the well-known port 4840 of a
machine and knows the servers registered with it. `DiscoverServers` asks it
for everything it knows:

```go
res, err := opcua.DiscoverServers(ctx, "plant-gateway") // opc.tcp://plant-gateway:4840
if err != nil {
    log.Fatal(err)
}
for _, app := range res.Servers { // FindServers: the LDS and its registered servers
    fmt.Println(app.ApplicationURI, app.DiscoveryURLs)
}
if res.MulticastSupported { // FindServersOnNetwork: found with mDNS
    for _, s := range res.ServersOnNetwork {
        fmt.Println(s.RecordID, s.ServerName, s.DiscoveryURL, s.ServerCapabilities)
    }
}
```

`host` may also be `host:port` or a complete `opc.tcp://` URL;
`opcua.DiscoveryURL(host)` shows what is queried. A discovery server without
the multicast extension is not an error: `MulticastSupported` is false.

The services with all their parameters are client methods. They need a
SecureChannel but no session, so `Dial` is enough:

```go
c, _ := opcua.NewClient(opcua.DiscoveryURL("plant-gateway"), opcua.InsecureNoSecurity())
if err := c.Dial(ctx); err != nil {
    log.Fatal(err)
}
defer c.Close(ctx)

// only these servers, names in German where available
found, err := c.FindServersWithFilter(ctx, []string{"de"}, []string{"urn:factory:press7"})

// servers with historical data, 100 records at a time
var next uint32
for {
    page, err := c.FindServersOnNetworkWithFilter(ctx, next, 100, []string{"HD"})
    if err != nil {
        break
    }
    // start over if page.LastCounterResetTime changes
    last := next
    for _, s := range page.Servers {
        if s.RecordID <= last {
            continue // the start record again, from some servers
        }
        // ... use s
        next = s.RecordID
    }
    if next == last {
        break
    }
}
```

The server returns the records with an id greater than `startingRecordId`
(Part 4 §5.5.3.2), so the next page starts at the id of the last record. Some
servers return that record again (open62541 1.5.11,
[interop gaps](interop-gaps.md)); the loop above skips it and ends when a page
brings no greater id.

A discovered server is connected to through one of its discovery URLs:
`GetEndpoints` there, then `NewClient` with the chosen endpoint. The URL of a
server found with mDNS carries a `.local` host name, which the client machine
must be able to resolve.

**Without a discovery server.** A client that has no LDS with the multicast
extension to ask finds the servers that announce themselves with mDNS itself
(Part 12 §4.3.4, Annex C):

```go
b, err := opcua.NewNetworkBrowser(opcua.NetworkBrowserConfig{Interfaces: []string{"eth0"}})
if err != nil {
    log.Fatal(err)
}
defer b.Close()
time.Sleep(time.Second)
for _, s := range b.Servers("DA") { // every capability given; none for all servers
    fmt.Println(s.ServerName, s.DiscoveryURL, s.ServerCapabilities)
}
```

`Servers` returns the table as it is at that time: opc.tcp and opc.wss
DiscoveryUrls, at most `MaxServers` (1024). Nothing browses the network unless
an application creates a browser. The limits of the server's mDNS apply
(UDP port 5353, the local network segment, no authentication: see
[security.md](security.md#multicast-discovery-mdns)).

**Registering a server.** `RegisterServer` and `RegisterServer2` register a
server with the discovery server, renew its registration and
(`IsOnline: false`) remove it:

```go
resp, err := c.RegisterServer2(ctx, &ua.RegisteredServer{
    ServerURI:     "urn:factory:press7",
    ServerNames:   []*ua.LocalizedText{ua.NewLocalizedText("Press 7")},
    ServerType:    ua.ApplicationTypeServer,
    DiscoveryURLs: []string{"opc.tcp://press7:4841"},
    IsOnline:      true,
}, &ua.MdnsDiscoveryConfiguration{MdnsServerName: "Press 7", ServerCapabilities: []string{"DA"}})
// resp.ConfigurationResults[0] is BadNotSupported if the discovery server has no mDNS
```

A discovery server normally only accepts this on a secured channel opened
with the certificate of the server that is being registered, and the
registration expires unless it is renewed (every 10 minutes is customary). A
go-opcua server does all of it by itself: see
`server.WithDiscoveryRegistration` in the [server guide](server-guide.md#discovery).

### Detecting new servers and changed endpoints

`WatchServers` and `WatchEndpoints` call FindServers and GetEndpoints again
and again and report what is different: the ConformanceUnits Discovery Client
Find Servers Dynamic ("Detect new Servers after an initial FindServers Service
call") and Discovery Client Get Endpoints Dynamic ("Detect changes to the
Endpoints after an initial GetEndpoints Service call") of OPC 10000-7. Nothing
polls unless an application ranges over one of them.

```go
for change, err := range opcua.WatchServers(ctx, opcua.DiscoveryURL("plant-gateway"), time.Minute) {
    if err != nil {
        log.Println(err) // this call failed (the last error is ctx.Err()); the next one is a minute away
        continue
    }
    for _, app := range change.New { // empty the first time: change.Servers has the initial list
        fmt.Println("new server", app.ApplicationURI, app.DiscoveryURLs)
    }
}

for change, err := range opcua.WatchEndpoints(ctx, "opc.tcp://server:4840", time.Minute) {
    // change.Endpoints, change.Added, change.Removed
}
```

- The first value has the initial list. After that, a value comes only when
  there is a new server, or a change of the endpoints.
- A server is its ApplicationUri (Part 4 §5.5.2.1). One that was gone from a
  response and is back is new again; a server that is gone is not reported.
- Endpoints are compared by the fields of Part 4 §5.5.1 (ApplicationUri,
  EndpointUrl, SecurityMode, SecurityPolicyUri, UserIdentityTokens,
  TransportProfileUri, SecurityLevel) and the server certificate, in any
  order. An endpoint that changed is in `Added` as it is now and in `Removed`
  as it was.
- Bounds: one call at a time, the interval counted from the end of the call
  before (default `opcua.DefaultDiscoveryWatchInterval`, a minute; at least
  100 ms), each within the `DialTimeout` and the `RequestTimeout` of the
  options. The calls run in the goroutine of the loop and no call is made
  while its body runs: there is nothing to close. `break` or a done `ctx` ends
  the watch.
- The answers come over a channel without security. A new server is a hint,
  and changed endpoints are a reason to select one again; a connected client
  is not changed.

### Connection diagnostics (ping)

To test connectivity at different layers:

- **TCP only** — Use `uacp.DialTCP(ctx, endpoint)` to open a raw TCP connection; close the returned `net.Conn` when done. Use this to verify TCP reachability without OPC UA handshakes.
- **SecureChannel** — Call `Client.Dial(ctx)` (no session).
- **Session + Auth + Browse** — Call `Client.Connect(ctx)` then e.g. `Client.BrowseAll(ctx, ua.NewNumericNodeID(0, id.RootFolder))` to verify full stack (session, auth, browse root).

A "ping" or connection-test command can run these steps in order and report which layer failed.

### Server diagnostics

Typed helpers read the diagnostics a server exposes (Part 5 §6.3.3):

```go
sum, err := c.ServerDiagnosticsSummary(ctx)        // *ua.ServerDiagnosticsSummaryDataType
on, err := c.ServerDiagnosticsEnabled(ctx)         // EnabledFlag
sessions, err := c.SessionDiagnostics(ctx)         // SessionDiagnosticsArray
own, err := c.SessionDiagnosticsOf(ctx, nil)       // the diagnostics object of this session
sec, err := c.SessionSecurityDiagnosticsOf(ctx, nil)
subs, err := c.SubscriptionDiagnostics(ctx)        // SubscriptionDiagnosticsArray
rates, err := c.SamplingIntervalDiagnostics(ctx)
err = c.SetServerDiagnosticsEnabled(ctx, true)     // usually an administrator only; resets the counters
```

`SessionDiagnosticsOf` and `SessionSecurityDiagnosticsOf` take a SessionId
(nil for the client's own session) and resolve the variable below the
session's diagnostics object. `SessionSecurityDiagnostics` (the array) is
usually readable by a SecurityAdmin over an encrypted channel only.

### DiagnosticInfo

`opcua.ReturnDiagnostics(mask)` sets the `ReturnDiagnostics` mask of every
request, e.g. `ua.ReturnDiagnosticsAll`; a request that sets a mask in its own
`RequestHeader` keeps it. Operation diagnostics are in the `DiagnosticInfos`
of the response; resolve them against the string table with
`resp.ResponseHeader.Diagnostic(resp.DiagnosticInfos[i])`, which returns a
`*ua.Diagnostic` (SymbolicID, NamespaceURI, LocalizedText, Locale,
AdditionalInfo, InnerStatusCode, Inner). A request the server rejects as a
whole fails with a `*opcua.ServiceError` carrying the resolved service
diagnostics; it unwraps to the `ua.StatusCode`, so `errors.Is(err,
ua.StatusBadTooManyOperations)` keeps working:

```go
c, _ := opcua.NewClient(url, opcua.ReturnDiagnostics(ua.ReturnDiagnosticsAll))
...
if _, err := c.Read(ctx, req); err != nil {
    var se *opcua.ServiceError
    if errors.As(err, &se) {
        log.Printf("%v: %s", se.StatusCode, se.Diagnostic)
    }
}
```

---

## Client Options

| Option | Purpose |
|--------|---------|
| `SecurityPolicy(name)` | Security policy (`"None"`, `"Basic256Sha256"`, etc.) |
| `SecurityMode(mode)` | Message security mode |
| `Certificate(cert)` | Client certificate (DER bytes) |
| `PrivateKey(key)` | Client private key (RSA) |
| `IssuerCertificates(certs...)` | Sends the issuers of the client certificate after it ([security.md](security.md#sending-issuer-certificates)) |
| `PrivateKeySigner(key)`, `PrivateKeyFile(path)` | Client private key of any supported type: RSA, ECDSA (NIST or Brainpool), Ed25519, Ed448 (a `crypto.Signer`, e.g. an HSM) |
| `AuthAnonymous()` | Anonymous authentication |
| `AuthUsername(user, pass)` | Username/password authentication |
| `AuthCertificate(cert)` | Certificate-based authentication |
| `AuthIssuedToken(data)` | One issued token (a JWT) for the lifetime of the client |
| `AuthIssuedTokenSource(source)` | Issued tokens that expire: asked for at each ActivateSession and before the expiration ([security.md](security.md#issued-tokens)) |
| `AutoReconnect(bool)` | Enable automatic reconnection |
| `ReconnectInterval(d)` | Time between reconnect attempts |
| `WithRetryPolicy(p)` | Send failed requests again, see [Retries](#retries-and-requests-with-an-unknown-outcome); none by default |
| `RetryUnknownOutcome(bool)` | Let the policy also repeat a request that changes something and may have been carried out (default false) |
| `SessionTimeout(d)` | Session timeout duration |
| `SessionKeepAlive(d)` | Idle time after which the client sends a keep-alive Read (default: half the revised session timeout; `0` turns it off), see [Session keep-alive](#session-keep-alive) |
| `MonitorServerState(d, handler)` | Read the ServerStatus every `d`, report state changes and disconnect from a server that shuts down, see [Server state](#server-state) |
| `WaitForEstimatedReturnTime(limit)` | Reconnect after the EstimatedReturnTime of the server, see [Server state](#server-state) |
| `ApplicationURI(uri)` | Application URI (auto-read from cert if provided) |
| `WithDefaultCertificate(certFile, keyFile)` | Certificate and key from these files, created on the first start ([security.md](security.md#default-certificate)) |
| `ApplicationName(name)` | Application name |
| `WithConnStateHandler(fn)` | Connection state change callback |
| `SecurityFromEndpoint(ep, auth)` | Auto-configure from discovered endpoint |
| `DiscoveredEndpoints(eps)` | The endpoint list the endpoint was selected from, compared with the CreateSession response ([security guide](security.md#auto-detection)) |
| `InsecureSkipDiscoveredEndpointsCheck()` | Do not compare the discovered endpoint list with the CreateSession response |
| `AllowObsoleteSecurityPolicies(policies...)` | Allow Basic128Rsa15 or Basic256, each by name; refused without it |
| `InsecureNoSecurity()` | Connect without message security; required for policy None over opc.tcp (INSECURE) |
| `InsecureSkipVerify()` | Skip server certificate validation (INSECURE, dev only) |
| `TrustedCertificates(certs...)` | Add CA/self-signed certs to trust pool |
| `TrustList(tl)` | Validate server certificates against a whole trust list with its revocation lists ([security guide](security.md#trust-list-with-revocation-client)), for new connections and at every renewal of the SecurityToken; `Client.SetTrustList` replaces it |
| `TrustListValidation(o)` | Suppress a missing revocation list of the `TrustList` |
| `ServerCertificateCAFlag(p)` | Accept a server certificate with the cA flag TRUE also without a revocation check (`opcua.CAFlagAccept`), or never (`opcua.CAFlagRefuse`) ([security guide](security.md#certificate-usage)) |
| `StrictServerCertificateUsage()` | Refuse a server certificate also for the usage errors that may be suppressed ([security guide](security.md#certificate-usage)) |
| `OnUntrustedCertificate(h)` | Decide about a valid server certificate that is not trusted, within `UntrustedCertificateWait` (default 30 s) ([security guide](security.md#unknown-server-certificates)) |
| `InsecureAcceptAnyValidCertificate()` | Accept every valid server certificate, trusted or not (INSECURE) |
| `ReverseConnect(listenAddr, opts...)` | Wait for the server to connect instead of dialling it ([reverse connect](#reverse-connect)) |
| `ReverseConnectListener(l, opts...)` | Reverse connect through a shared `*uacp.ReverseListener` |
| `DialTimeout(d)` | Time allowed to establish the connection, or to wait for a reverse connection |
| `TLSConfig(cfg)` | TLS of `opc.wss` / `opc.https` endpoints (trusted roots, client certificate for mutual TLS) |
| `HTTPClient(c)` | `*http.Client` of `opc.https` endpoints |
| `ReturnDiagnostics(mask)` | Ask the server for DiagnosticInfos on every request ([DiagnosticInfo](#diagnosticinfo)) |
| `DynamicTypeDecoding(bool)` | Decode Structures without a Go type with the server's DataTypeDefinition ([structures without a Go type](#structures-without-a-go-type)) |
| `MaxPublishRequests(n)` | Largest number of Publish requests kept outstanding (default 10), see [Capacities](#capacities) |

### Capacities

The core capacities of a client, as the ConformanceUnit Documentation - Core
Capacities of OPC 10000-7 asks an application to document them. An
application that changes a default documents its own value.

| Capacity | Default | Option |
|---|---|---|
| SecureChannels | one per `Client`; a reconnect replaces it. The library does not limit the number of `Client`s of a process | |
| Sessions | one per `Client` at a time (the ConformanceUnit Session Client Single Session); a reconnect activates it again or replaces it | |
| Requests in flight | not limited by the client; each waits up to the request timeout (10 s) | `RequestTimeout` |
| Message size | 65535-byte buffers; a message up to the server's MaxMessageSize and MaxChunkCount, or 2 MiB and 512 chunks when the server sets none | `Dialer` (`uacp.Acknowledge`) |
| Variant array | 65535 elements over all dimensions (`ua.MaxVariantArrayLength`) | |
| Acknowledgements | at most 4096 wait for the next Publish request, the newest (a limit of this client) | - |
| Operations per request | the OperationLimits of the server (OPC 10000-5 §6.3.11): every service they apply to splits a larger request, see [operation limits](#operation-limits); `Call` sends one Method; `Client.Send` sends the request as it is; `ReadMulti` sends at most 32 nodes per Read | `ReadMultiWithChunkSize` |
| Browse continuation points | not limited by the client; `BrowseAll` and `Node.BrowseAll` follow one continuation point per node until it is used up, within the server's MaxBrowseContinuationPoints | |
| History continuation points | not limited by the client; `ReadHistoryAll` follows one and releases it when the iteration stops early | |
| Subscriptions | not limited by the client: the server's MaxSubscriptionsPerSession applies | |
| Publish requests | one per Subscription and one more outstanding, at most 10; after `Bad_TooManyPublishRequests`, no more than the server held for the rest of the session | `MaxPublishRequests` |
| MonitoredItems | not limited by the client; `Monitor` splits its items by the server's MaxMonitoredItemsPerCall | |
| Retransmission queue | none in the client: a sequence number gap is filled with Republish from the server's queue; the messages of the subscription received meanwhile wait, the other subscriptions go on | |
| Notifications per Publish response | 10000 requested (MaxNotificationsPerPublish) | `SubscriptionParameters` |
| Queue of a Subscription | the channel the application passes to `Subscribe`; the client waits until it takes each notification, and meanwhile delivers nothing to any subscription. Nothing is dropped. With a delivery queue: up to `DeliveryQueueSize` notifications per subscription besides the channel's buffer, the newest or the oldest dropped beyond it and counted, see [delivery to the channel](#delivery-to-the-channel) | `SubscriptionParameters.Delivery`, `DeliveryQueueSize` |


### Operation limits

The client honours the OperationLimits of the server (OPC 10000-5 §6.3.11):
"The Client shall honour Server limits described in ServerCapabilites Object
of Server" (OPC 10000-7, Base Info Client Honour Operation Limits). It reads
them once per session, before the first request with more than one operation.
A request with more operations than its limit goes as several requests, one
after the other, and their results come back as one response, in the order of
the operations.

| Limit | Requests |
|---|---|
| MaxNodesPerRead, MaxNodesPerWrite | `Read`, `Write` and the calls built on them |
| MaxNodesPerBrowse | `Browse`, `BrowseNext` |
| MaxNodesPerRegisterNodes | `RegisterNodes`, `UnregisterNodes` |
| MaxNodesPerTranslateBrowsePathsToNodeIds | `TranslateBrowsePathsToNodeIDs` |
| MaxNodesPerNodeManagement | `AddNodes`, `DeleteNodes`, `AddReferences`, `DeleteReferences` |
| MaxNodesPerHistoryReadData, MaxNodesPerHistoryReadEvents | the HistoryRead calls; the AggregateType list of `HistoryReadProcessed` is split with the nodes |
| MaxNodesPerHistoryUpdateData, MaxNodesPerHistoryUpdateEvents | the HistoryUpdate calls |
| MaxMonitoredItemsPerCall | `Monitor`, `ModifyMonitoredItems`, `SetMonitoringMode`, `Unmonitor`, `SetTriggering` (the sum of its links, the links to remove first), and the recreation of a subscription after a reconnect |

When one of the requests fails, the call fails with its error. What the
requests before it left on the server and the caller does not get is undone,
best effort: `RegisterNodes` unregisters, `Monitor` deletes the items it
created, and Browse and history continuation points are released. Other
changes stay: the values of a `Write`, for example, are written. A server
that exposes no limit, or whose limits cannot be read, gets the request whole.

### Time synchronization

The client takes every timestamp it writes (the Timestamp of the
RequestHeader of each request, and the times it compares certificates and
timers against) from the clock of the operating system, through the Go
runtime (`time.Now`), and never sets that clock. Its time synchronization
mechanism is the one of the operating system (the ConformanceUnit Time Sync –
OS based support of OPC 10000-7): synchronize the host with NTP (chrony,
systemd-timesyncd, ntpd, the Windows Time service) or PTP (linuxptp), as the
deployment requires. The library implements no NTP, PTP, IEEE 802.1AS or OPC
UA based time synchronization of its own, and has no setting for an acceptable
clock skew (Time Sync - Configure Clock Skew).

---

## Reading Values

### Single Value

```go
// High-level helper — reads the Value attribute
dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, 2258))
if err != nil {
    log.Fatal(err)
}
fmt.Println("Server time:", dv.Value.Value())
```

### Multiple Values

```go
dvs, err := c.ReadValues(ctx,
    ua.NewNumericNodeID(2, 1001),
    ua.NewNumericNodeID(2, 1002),
    ua.NewNumericNodeID(2, 1003),
)
if err != nil {
    log.Fatal(err)
}
for _, dv := range dvs {
    fmt.Println(dv.Value.Value())
}
```

### Batch read (ReadMulti)

For many node/attribute pairs (e.g. whole subtrees or bulk export), use `ReadMulti`. It chunks requests by server limits (default 32 items per request) and returns results in the same order as the input. Each result includes `DataValue` and `StatusCode`. A Read response without one result per item of its chunk fails the batch with `ua.StatusBadUnknownResponse`, as it does `ReadValues` and `WriteValues`.

```go
items := []opcua.ReadItem{
    {NodeID: n1, AttributeID: ua.AttributeIDValue},
    {NodeID: n2, AttributeID: ua.AttributeIDDisplayName},
}
results, err := c.ReadMulti(ctx, items)
// optional: opcua.ReadMultiWithChunkSize(16) to override chunk size
```

### Using the Node Helper

The `Node` type provides convenience methods for common attributes:

```go
node := c.Node(ua.NewNumericNodeID(2, 1001))

// Read the value
v, err := node.Value(ctx)

// Read other attributes
name, err := node.DisplayName(ctx)
class, err := node.NodeClass(ctx)
desc, err := node.Description(ctx)
browseName, err := node.BrowseName(ctx)
accessLevel, err := node.AccessLevel(ctx)
```

### Low-Level Read

For full control over the read request:

```go
req := &ua.ReadRequest{
    MaxAge:             2000,
    TimestampsToReturn: ua.TimestampsToReturnBoth,
    NodesToRead: []*ua.ReadValueID{
        {
            NodeID:      ua.NewNumericNodeID(2, 1001),
            AttributeID: ua.AttributeIDValue,
        },
    },
}

resp, err := c.Read(ctx, req)
if err != nil {
    log.Fatal(err)
}
for _, result := range resp.Results {
    fmt.Println(result.Value.Value())
}
```

### Structures without a Go type

A value of a Structure or Union is an `*ua.ExtensionObject`. Its `Value`
is the Go type registered with `ua.RegisterExtensionObject` for its
encoding; without one the client keeps the body in `RawBody` and Read
reports `StatusBadDataTypeIDUnknown`. With `DynamicTypeDecoding` the client
decodes such a body with the DataTypeDefinition Attribute the server gives
the DataType (OPC 10000-3 §5.8.3):

```go
c, err := opcua.NewClient(endpoint, opcua.DynamicTypeDecoding(true))
// ...
dv, err := c.ReadValue(ctx, nodeID)
if err != nil {
    log.Fatal(err)
}
eo := dv.Value.Value().(*ua.ExtensionObject)
if v, ok := eo.Value.(*ua.DynamicStructure); ok {
    name, _ := v.Field("Name") // fields by name, or v.Fields in order
    fmt.Println(v.Type.Name, name)
}
```

The values of Read, Call, HistoryRead and subscriptions are decoded. The
client resolves a new type once (a Browse of its encoding, a Read and a
Browse per DataType it uses, in batches of 10) and keeps it by namespace
URI, so the same types serve a reconnect to a server whose namespace table
changed. A type registered in Go comes first; a value the client cannot
decode keeps its `RawBody` and the call does not fail.

The structures of one value have at most 2^20 fields more than it has bytes,
and are decoded through at most 32 levels of Variants; the rest stays
undecoded. The client keeps at most 10000 DataTypes and resolves no others
then, and remembers at most 10000 encodings the server does not know. These
are limits of this library.

To send a value, load its DataType and fill a new structure; it encodes
itself:

```go
if err := c.LoadDataTypes(ctx, dataTypeID); err != nil {
    log.Fatal(err)
}
v, err := c.DynamicTypes().New(dataTypeID)
if err != nil {
    log.Fatal(err)
}
v.Set("Name", "pump")
v.Set("Speed", 1450.0)
_, err = c.WriteNodeValue(ctx, nodeID, ua.NewExtensionObject(v))
```

Without the option nothing is decoded; `c.DecodeExtensionObjects(ctx, dv)`
decodes a value on request. Over the UA JSON mappings of HTTPS and WebSockets
the option also decodes the JSON bodies a server sends (OPC 10000-6 §5.4.2.16,
§5.4.6 to §5.4.8), whose UaTypeId is the DataType; without it a response with a
JSON body of a type without a Go type is refused (`Bad_DecodingError`), as it
is with a DataType the client cannot resolve. A body in UA Binary or XML stays,
with the DataType as TypeID if the client has not loaded it;
`c.DecodeExtensionObjects` decodes a binary one. A program that decodes JSON
itself gives `ua.DecodeJSON` the option `ua.WithDynamicTypes`. A
DataTypeDictionary (the 1.03 mechanism) is not supported; see LIMITATIONS.md.

---

## Writing Values

### Single Value

```go
status, err := c.WriteValue(ctx,
    ua.NewNumericNodeID(2, 1001),
    &ua.DataValue{
        EncodingMask: ua.DataValueValue,
        Value:        ua.MustVariant(42.0),
    },
)
if err != nil {
    log.Fatal(err)
}
if status != ua.StatusOK {
    log.Fatal("write failed:", status)
}
```

### Multiple Values

```go
statuses, err := c.WriteValues(ctx,
    &ua.WriteValue{
        NodeID:      ua.NewNumericNodeID(2, 1001),
        AttributeID: ua.AttributeIDValue,
        Value: &ua.DataValue{
            EncodingMask: ua.DataValueValue,
            Value:        ua.MustVariant(42.0),
        },
    },
    &ua.WriteValue{
        NodeID:      ua.NewNumericNodeID(2, 1002),
        AttributeID: ua.AttributeIDValue,
        Value: &ua.DataValue{
            EncodingMask: ua.DataValueValue,
            Value:        ua.MustVariant("hello"),
        },
    },
)
```

---

## Browsing

### Browse All References

```go
refs, err := c.BrowseAll(ctx, ua.NewNumericNodeID(0, id.ObjectsFolder))
if err != nil {
    log.Fatal(err)
}
for _, ref := range refs {
    fmt.Printf("%s: %s (%v)\n", ref.NodeID.NodeID, ref.BrowseName.Name, ref.NodeClass)
}
```

### Node Iterator

The `Node` type provides an `iter.Seq2` iterator that handles continuation points:

```go
node := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))

for ref, err := range node.BrowseAll(ctx,
    id.HierarchicalReferences,
    ua.BrowseDirectionForward,
    ua.NodeClassAll,
    true, // Include subtypes
) {
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("%s: %s\n", ref.NodeID.NodeID, ref.BrowseName.Name)
}
```

The browse helpers return a Bad StatusCode of the BrowseResult as the error (a `ua.StatusCode`): browsing an unknown node gives `ua.StatusBadNodeIDUnknown`, not an empty result.

A reference whose NodeID or TypeDefinition has the NamespaceURI of a namespace
of `Client.Namespaces` is returned with the index of that namespace and without
the URI ("the NamespaceIndex inside the NodeId shall be ignored", Part 6
§5.2.2.10), and so are the targets of TranslateBrowsePathsToNodeIDs and the Nodes
of QueryFirst and QueryNext. This takes
no request: after a change of the server's NamespaceArray call
`Client.UpdateNamespaces`. An id with another URI or of another server
(ServerIndex) is returned as the server sent it, and `Walk` and
`BrowseWithDepth` do not descend into it. `Node.ReferencedNodes` leaves it out, for
a `Node` is one of the connected server, and `Node.TypeDefinition` is nil for it.
The path helpers, the diagnostics and alarm metrics helpers and the packages `gds`,
`rolemgmt`, `filetransfer`, `pubsub/remote`, `uafx` and `uafx/fxcm` pass it over: a
browse path with such targets only is `Bad_NoMatch`.

### Low-Level Browse

```go
req := &ua.BrowseRequest{
    View: &ua.ViewDescription{},
    RequestedMaxReferencesPerNode: 100,
    NodesToBrowse: []*ua.BrowseDescription{
        {
            NodeID:          ua.NewNumericNodeID(0, id.ObjectsFolder),
            BrowseDirection: ua.BrowseDirectionForward,
            ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
            IncludeSubtypes: true,
            ResultMask:      uint32(ua.BrowseResultMaskAll),
        },
    },
}

resp, err := c.Browse(ctx, req)
```

### Recursive browse (BrowseWithDepth)

When you need a **slice** of all references up to a given depth (e.g. for filtering or batch display), use `Node.BrowseWithDepth`. It performs client-side recursion (multiple Browse calls, like `Walk`/`WalkLimit`) and returns a flat list with depth. Standard OPC UA Browse is single-level; recursion is implemented in the client.

```go
node := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
opts := opcua.BrowseWithDepthOptions{
    MaxDepth:        3,
    IncludeSubtypes: true,
}
results, err := node.BrowseWithDepth(ctx, opts)
for _, r := range results {
    fmt.Printf("depth %d: %s\n", r.Depth, r.Ref.NodeID)
}
```

---

## Resolving paths to nodes (browse path translation)

The **TranslateBrowsePathsToNodeIDs** service resolves a path of browse names to a NodeID. This is essential when you have a logical path (e.g. `"Server.ServerStatus"` or `"Objects.MyDevice.Temperature"`) and need a `Node` to read, write, or subscribe.

**Path semantics summary:**

| API | Start node | Namespace | Error |
|-----|------------|-----------|--------|
| `NodeFromPath(ctx, path)` | Objects folder (i=85) | All segments ns=0 | (nil, err) if path not found or service fails |
| `NodeFromPathInNamespace(ctx, ns, path)` | Objects folder (i=85) | All segments use ns | Same |
| `NodeFromQualifiedPath(ctx, path)` | Objects folder (i=85) | Per-segment `ns:name` (e.g. `0:Server.0:ServerStatus`) | (nil, err) if path invalid, not found, or service fails |
| `node.TranslateBrowsePathInNamespaceToNodeID(ctx, ns, path)` | Receiver node | All segments use ns | (nil, err); err may be ua.StatusCode |
| `node.TranslateBrowsePathsToNodeIDs(ctx, pathNames)` | Receiver node | Per-segment (QualifiedName.NamespaceIndex) | Same |

A segment is the BrowseName of a node with its namespace: namespace 0 is the namespace of the OPC UA standard, not a wildcard (OPC 10000-4 A.2). A path that leads to several nodes resolves to the first target of the server, which is the one the type definition of the start node declares, if there is one (OPC 10000-4 §5.9.4); `Client.TranslateBrowsePathsToNodeIDs` returns all of them.

### High-level: resolve from Objects folder

**NodeFromPath** resolves a dot-separated path from the server's Objects folder (namespace 0):

```go
node, err := c.NodeFromPath(ctx, "Server.ServerStatus")
if err != nil {
    log.Fatal(err)
}
v, err := node.Value(ctx)
```

**NodeFromPathInNamespace** does the same but interprets all path segments in a given namespace index (e.g. for custom namespaces):

```go
node, err := c.NodeFromPathInNamespace(ctx, 1, "MyFolder.Sensor1.Temperature")
if err != nil {
    log.Fatal(err)
}
dv, err := c.ReadValue(ctx, node.ID)
```

**NodeFromQualifiedPath** uses namespace-qualified path syntax: each segment is `ns:name` (e.g. `0:Server.0:ServerStatus` or `2:DeviceSet.4:PLC_Name`). Namespace indices are decimal (0–65535). Use this when different path segments belong to different namespaces:

```go
node, err := c.NodeFromQualifiedPath(ctx, "0:Server.0:ServerStatus")
if err != nil {
    log.Fatal(err)
}
```

**Symbolic node names:** For a single well-known standard node (e.g. `CurrentTime` → i=2258, `ServerStatus` → i=2256, `Objects` → i=85), use `ua.StandardNodeID(name)` to get a `*ua.NodeID` without parsing. Useful for CLI flags like `get value -n CurrentTime`. Returns `(nil, false)` if the name is not in the standard set.

```go
if nodeID, ok := ua.StandardNodeID("CurrentTime"); ok {
    v, _ := c.Node(nodeID).Value(ctx)
}
```

### From a custom starting node

When the path does not start from the server's Objects folder, use a **Node** and **TranslateBrowsePathInNamespaceToNodeID**:

```go
root := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
nodeID, err := root.TranslateBrowsePathInNamespaceToNodeID(ctx, 0, "Server.ServerStatus")
if err != nil {
    log.Fatal(err)
}
node := c.Node(nodeID)
```

For multiple path segments in a specific namespace:

```go
root := c.Node(ua.NewStringNodeID(1, "MyDevice"))
nodeID, err := root.TranslateBrowsePathInNamespaceToNodeID(ctx, 1, "Sensors.Temperature")
if err != nil {
    log.Fatal(err)
}
node := c.Node(nodeID)
```

### Low-level: multiple paths in one request

For full control (e.g. multiple paths or custom reference types), use **TranslateBrowsePathsToNodeIDs** on a Node with a slice of [ua.QualifiedName](https://pkg.go.dev/github.com/otfabric/go-opcua/ua#QualifiedName) segments:

```go
root := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
names := []*ua.QualifiedName{
    {NamespaceIndex: 0, Name: "Server"},
    {NamespaceIndex: 0, Name: "ServerStatus"},
}
nodeID, err := root.TranslateBrowsePathsToNodeIDs(ctx, names)
if err != nil {
    log.Fatal(err)
}
node := c.Node(nodeID)
```

---

## Subscriptions

### Using the Builder (Recommended)

The fluent builder API is the simplest way to create subscriptions:

```go
sub, notifyCh, err := c.NewSubscription().
    Interval(100 * time.Millisecond).
    Monitor(
        ua.NewNumericNodeID(2, 1001),
        ua.NewNumericNodeID(2, 1002),
    ).
    Start(ctx)
if err != nil {
    log.Fatal(err)
}
defer sub.Cancel(ctx)

// Process notifications
for msg := range notifyCh {
    if msg.Error != nil {
        log.Println("error:", msg.Error)
        continue
    }
    switch v := msg.Value.(type) {
    case *ua.DataChangeNotification:
        for _, item := range v.MonitoredItems {
            fmt.Printf("Item %d: %v\n", item.ClientHandle, item.Value.Value.Value())
        }
    case *ua.EventNotificationList:
        for _, event := range event.Events {
            fmt.Println("Event:", event.EventFields)
        }
    }
}
```

A notification with an `Error` can be about a Publish request the server refused
(`Bad_UserAccessDenied`, an HTTP status). Publishing has stopped then until the
client recovers its connection or session; a lost connection is recovered
without such an `Error` (see [With Auto-Reconnection](#with-auto-reconnection)).

Builder options:
- `Interval(d)` — Publishing interval (how often the server sends notifications to the client)
- `SamplingInterval(d)` — Requested sampling interval for monitored items (how often the server samples each node). Independent of publishing interval. If not set, server uses fastest practical rate.
- `DataChangeFilter(trigger, deadbandType, deadbandValue)` — Data-change filter for the items added by the `Monitor` calls that follow (see [Data-change filters](#data-change-filters))
- `LifetimeCount(n)` — Lifetime count (go-opcua servers revise so `LifetimeCount >= 3 × MaxKeepAliveCount`, and interval × LifetimeCount to at most one hour unless configured otherwise)
- `MaxKeepAliveCount(n)` — Max keep-alive count
- `MaxNotificationsPerPublish(n)` — Max notifications per publish (`MoreNotifications` when more remain)
- `Priority(p)` — Subscription priority
- `Monitor(nodeIDs...)` — Add nodes for data change monitoring
- `MonitorItems(items...)` — Add custom monitored item requests (set `QueueSize` / `DiscardOldest` here)
- `MonitorEvents(filter, nodeIDs...)` — Event notifier monitoring with an `EventFilter`
- `NotifyChannel(ch)` — Use a custom notification channel
- `DeliveryQueue(size, policy)` — A bounded delivery queue in front of the channel (see [Delivery to the channel](#delivery-to-the-channel))
- `Timestamps(ts)` — Timestamps to return on DataChange notifications (same enum as Read)

Against go-opcua servers (v1.3.0+), monitored-item queues follow Part 4: Overflow InfoBit when `QueueSize > 1` and the queue overflows; `DiscardOldest=false` keeps the oldest `QueueSize-1` samples plus the newest.

If the server closes the connection during `Subscribe` (CreateSubscription) or `Monitor` (CreateMonitoredItems)—for example when the server does not support event or alarm subscriptions—the returned error wraps `io.EOF` with a message suggesting that limitation. Use `errors.Is(err, io.EOF)` to detect it. This applies both to `Start()` (which calls both) and to direct `Subscribe`/`Monitor` calls.

### Data-change filters

A `DataChangeFilter` tells the server which changes to report. The trigger
selects what counts as a change; the deadband suppresses value changes that
stay close to the last reported value.

```go
// Report the node only when it moved by more than 0.5.
sub, notifs, err := c.NewSubscription().
    Interval(250 * time.Millisecond).
    DataChangeFilter(ua.DataChangeTriggerStatusValue, ua.DeadbandTypeAbsolute, 0.5).
    Monitor(nodeID).
    Start(ctx)
```

For a hand-built request, or with the `monitor` package, use
`opcua.NewDataChangeFilter`:

```go
req := opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 1)
req.RequestedParameters.Filter = opcua.NewDataChangeFilter(
    ua.DataChangeTriggerStatusValueTimestamp, ua.DeadbandTypeNone, 0)

res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, req)
// res.Results[0].StatusCode tells whether the server accepted the filter.
```

| Parameter | Values |
|-----------|--------|
| Trigger | `ua.DataChangeTriggerStatus` (status only), `ua.DataChangeTriggerStatusValue` (status or value; the default without a filter), `ua.DataChangeTriggerStatusValueTimestamp` (also the source timestamp) |
| Deadband type | `ua.DeadbandTypeNone`, `ua.DeadbandTypeAbsolute` (absolute change), `ua.DeadbandTypePercent` (percentage, 0–100, of the node's `EURange`) |

A deadband needs a numeric variable, and a percent deadband one with an
`EURange` property. A server that cannot apply the filter rejects that item
with a Bad status (`BadFilterNotAllowed`, `BadMonitoredItemFilterUnsupported`,
`BadDeadbandFilterInvalid`, `BadMonitoredItemFilterInvalid`) in the per-item
result; the other items of the request are created normally. go-opcua servers
(v1.6.0+) apply triggers, deadbands, the sampling interval and a monitored
item's `IndexRange`; earlier versions reported every change.

To change the filter of a live item, send the new one with
`Subscription.ModifyMonitoredItems`.

### Manual Subscription

```go
notifyCh := make(chan *opcua.PublishNotificationData, 100)

sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{
    Interval: 100 * time.Millisecond,
}, notifyCh)
if err != nil {
    log.Fatal(err)
}
defer sub.Cancel(ctx)

// Add monitored items
miReq := opcua.NewMonitoredItemCreateRequestWithDefaults(
    ua.NewNumericNodeID(2, 1001),
    ua.AttributeIDValue,
    0, // client handle
)

res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, miReq)
if err != nil {
    log.Fatal(err)
}

// Process notifications
for msg := range notifyCh {
    // ...
}
```

The same EOF wrapping applies: if the server closes the connection during `Subscribe` or `Monitor`, the error wraps `io.EOF` with a hint; use `errors.Is(err, io.EOF)` to detect it.

### Delivery to the channel

The client receives the Publish responses of all subscriptions on its own
goroutines and queues the notifications of each subscription for one
goroutine of the subscription, which decodes them and hands each
notification, and each error of the subscription, to its channel in the
order received. A consumer that does not keep up holds up only its own
subscription.
`SubscriptionParameters.Delivery` (or `SubscriptionBuilder.DeliveryQueue`)
chooses how; it is fixed when the subscription is created.

| Delivery | The client | A consumer that does not keep up | Lost |
|---|---|---|---|
| `DeliveryBlock` (default) | puts the NotificationMessage in a queue of `DeliveryQueueSize` messages (by default four times its headroom: 2 × `MaxPublishRequests` + 2) and goes on | holds up nothing else; when no more places than the headroom are free, the client suspends the publishing of the subscription on the server (SetPublishingMode) and enables it again when the queue has drained to half the room above the headroom; the monitored items of the server keep sampling into their own queues meanwhile | nothing in the client; if the queue fills nevertheless, the delivery fails: what it holds is discarded and counted, and the subscription is deleted |
| `DeliveryDropNewest`, `DeliveryQueueSize: n` | puts it in a queue of `n` notifications and goes on; one goroutine of the subscription hands them to the channel, oldest first | holds up nothing else; once `n` wait, each new notification is dropped | the newest, counted |
| `DeliveryDropOldest`, `DeliveryQueueSize: n` | as `DeliveryDropNewest` | as `DeliveryDropNewest`, but the oldest waiting notification makes room for the new one | the oldest, counted |

```go
sub, notifs, err := c.NewSubscription().
    Interval(100 * time.Millisecond).
    DeliveryQueue(1024, opcua.DeliveryDropOldest).
    Monitor(nodeID).
    Start(ctx)

st := sub.DeliveryStats() // Queued, Delivered, Dropped, Discarded
```

- A queue needs a positive size: `Subscribe` refuses `DeliveryQueueSize <= 0`
  with a policy that drops, and with `DeliveryBlock` a size that is not larger
  than its headroom, before it sends anything. There is no unbounded queue.
- `DeliveryBlock` is lossless in the client, not end to end: while the
  publishing is suspended, the queues of the monitored items on the server
  may overflow, under the rules of the specification (a queue of size one
  replaces its value without saying so). `Subscription.DeliveryState` says
  whether the delivery is active, suspended or failed;
  `DeliveryStats().Suspensions` and `Failures` count them, and
  `WithDeliveryHandler` is told each change. A suspended subscription is
  recreated or transferred with its publishing disabled, and a
  `SetPublishingMode` of the application is kept: the client does not enable
  a subscription the application disabled.
- What the client does with the protocol does not depend on the delivery: it
  acknowledges every NotificationMessage it receives with the next Publish
  request, keeps track of the sequence numbers, fills a gap with Republish and
  recovers the subscription after a reconnect (OPC 10000-4 §5.14.5, §5.14.6,
  §6.7). A notification the queue drops is lost in the application only: it is
  not asked for again, the server is not told, and it is not reported as a lost
  NotificationMessage (`SubscriptionRecoveryEvent`, the security event of a
  lost message).
- The first notification a subscription drops is logged at Warn, once.
  `DeliveryStats` has the counters: `Dropped` by the policy, `Discarded` when
  the subscription was cancelled, the client closed or the channel closed
  before the channel took them, `Delivered` and `Queued`.
- With `DeliveryBlock` the errors that Publish responses report for a
  subscription wait in a place of their own, one at a time: an error that
  arrives while one waits replaces it, and `DeliveryStats().Dropped` counts
  those replaced.
- The goroutine of the queue runs from `Subscribe` until `Subscription.Cancel`
  or `Client.Close`, which wait for it; the context given to `Subscribe` does
  not end it.
- The queue holds up to `DeliveryQueueSize` entries (NotificationMessages with
  `DeliveryBlock`, notifications otherwise) besides the one being handed over
  and those in the buffer of the channel. Its memory grows with what waits,
  up to the size.
- Do not close the channel while the subscription is in use: the application
  owns it, and the client never closes it. If the application closes it
  anyway, the send that finds it closed panics, with any delivery. The client
  recovers that panic, and no other, where it sends (on the goroutine of the
  queue) and stops that subscription:
  - it logs an error, once, with the `sub_id` and the policy;
  - it discards the notification and those that follow, and counts them in
    `DeliveryStats().Discarded`;
  - it cancels the subscription as `Subscription.Cancel` does, on a goroutine
    of its own: the client forgets it, deletes it on the server
    (DeleteSubscriptions, OPC 10000-4 §5.14.8) and does not recreate it after
    a reconnect. A `Cancel` of the application after that gets
    `Bad_SubscriptionIdInvalid` from the server.

  The NotificationMessages were acknowledged as they were received, as with
  every delivery; nothing is republished for them. The other subscriptions of
  the client, and its Publish requests, go on as before. Nothing is reported on
  the closed channel.

### Servers without Subscriptions

`WatchValues` reports values and their changes with a Subscription, and from a
server that does not support Subscriptions with the Read service alone: the
ConformanceUnit Subscription Client Fallback of OPC 10000-7, "The Client shall
interoperate with Servers that do not support Subscriptions by only using Read
Service".

```go
for change, err := range c.WatchValues(ctx, time.Second, temperature, pressure) {
    if err != nil {
        log.Println(err) // a Read failed, or the last error of the watch
        continue
    }
    fmt.Println(change.NodeID, change.Value.Status, change.Value.Value.Value())
}
```

- `interval` is the publishing and the sampling interval, or the pause between
  two Reads (default `opcua.DefaultWatchInterval`, 1 s; at least 10 ms between
  Reads). `change.Read` tells which of the two is used.
- It reads when the server answers CreateSubscription or CreateMonitoredItems
  with `Bad_ServiceUnsupported`, `Bad_NotImplemented` or `Bad_NotSupported`.
  Any other error, `Bad_TooManySubscriptions` for example, ends the watch. The
  choice is made once, at the start.
- With Read, the first value of each node and every later one with another
  status or value is reported, as a Subscription with the trigger STATUS_VALUE
  does (Part 4 §7.10). A change that is undone before the next Read is not
  seen. A Read that fails, during a reconnect for example, is reported, and
  the watch goes on.
- A node that cannot be read or monitored is a value with its Bad status and
  no `Value`.
- The Reads run in the goroutine of the loop, one at a time, within the
  `RequestTimeout`, and split by MaxNodesPerRead: there is nothing to close.
  `break`, a done `ctx` or `Client.Close` ends the watch, and the Subscription
  is deleted.
- Events need a Subscription. `Subscribe`, the builder and the `monitor`
  package do not fall back: they return the error of the server.

### Server Object Methods for subscriptions

The Methods of the Server Object of OPC 10000-5 §9 that take a subscription,
called with the contracts of `uamethod` on `Server_GetMonitoredItems` and the
others. The server allows them only in the session that owns the subscription
(`ua.StatusBadUserAccessDenied` otherwise); a Bad result is a
`*uamethod.CallError` that `errors.Is` matches with its StatusCode.

```go
sub, _ := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second}, notifyCh)

// Durable (§9.3, Part 4 §6.8): before the first Monitor; 0 asks for the
// longest lifetime of the server.
hours, err := sub.SetDurable(ctx, 12)

res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, miReq)

// The serverHandles (the ids Monitor returned) and clientHandles (§9.1).
items, err := sub.GetMonitoredItems(ctx)
fmt.Println(items.ServerHandles, items.ClientHandles)

// After NotificationMessages that Republish cannot recover: the next
// Publish response has the current value of each data item (§9.2, Part 4 §6.7).
err = sub.ResendData(ctx)
```

`Client.GetMonitoredItems`, `Client.ResendData` and
`Client.SetSubscriptionDurable` take the server's id of a subscription, for
example one taken over with `TransferSubscriptions`. `SetDurable` does not
change `RevisedLifetimeCount`, and a later `ModifySubscription` sets the
LifetimeCount of its parameters: "If the Client would like to keep the previous
life time setting, the Client needs to calculate the LifetimeCount" (Part 4
§6.8). A durable subscription is taken over by a new session with
`TransferSubscriptions`; one that the client recreates after a reconnect,
because the transfer failed, is not durable.

`Client.RequestServerStateChange` (§9.4) asks the server to change its state;
it needs a user with administrative rights, and on the go-opcua server a
signed channel:

```go
err := c.RequestServerStateChange(ctx, &uamethod.ServerTypeRequestServerStateChangeInput{
    State:               int32(ua.ServerStateShutdown),
    SecondsTillShutdown: 60,
    Reason:              ua.NewLocalizedText("firmware update"),
    EstimatedReturnTime: time.Now().Add(10 * time.Minute),
})
// ua.StatusBadUserAccessDenied: not an administrator;
// ua.StatusBadInvalidState: the server did not accept the state.
```

### Alarms and Conditions

`NewConditionEventFilter` selects the ConditionId and the condition fields
of Part 9 (EventId, EventType, SourceNode, Time, Message, Severity,
ConditionName, Retain, EnabledState, AckedState, ConfirmedState,
ActiveState, Comment, ShelvingState, ...); `ParseConditionEvent` turns each
event of such an item into a `ConditionEvent`. After `ConditionRefresh` the
server sends a RefreshStartEvent, the retained conditions and a
RefreshEndEvent (Part 9 §5.5.7):

```go
sub, ch, err := c.NewSubscription().
    Interval(200*time.Millisecond).
    MonitorEvents(opcua.NewConditionEventFilter(), ua.NewNumericNodeID(0, id.Server)).
    Start(ctx)
if err != nil {
    log.Fatal(err)
}
if err := sub.ConditionRefresh(ctx); err != nil { // or sub.ConditionRefresh2(ctx, itemID)
    log.Fatal(err)
}
for msg := range ch {
    enl, ok := msg.Value.(*ua.EventNotificationList)
    if !ok {
        continue
    }
    for _, f := range enl.Events {
        ev, err := opcua.ParseConditionEvent(f)
        if err != nil || ev.ConditionID == nil { // RefreshStart / RefreshEnd have none
            continue
        }
        if ev.Acked != nil && !*ev.Acked {
            // Acknowledge the state of this event; the EventId identifies it.
            err := c.Acknowledge(ctx, ev.ConditionID, ev.EventID, "seen")
            if errors.Is(err, ua.StatusBadConditionBranchAlreadyAcked) {
                // someone else was faster
            }
        }
    }
}
```

| Helper | Part 9 |
|---|---|
| `Acknowledge`, `Confirm` (conditionID, eventID, comment) | §5.7.3, §5.7.4 |
| `AddComment` (conditionID, eventID, comment; the server refuses an empty comment) | §5.5.6 |
| `EnableCondition`, `DisableCondition` | §5.5.4, §5.5.5 |
| `TimedShelve` (duration), `OneShotShelve`, `Unshelve`; `TimedShelve2`, `OneShotShelve2`, `Unshelve2` (with a comment) | §5.8.17 |
| `Suppress`, `Unsuppress`, `RemoveFromService`, `PlaceInService`, `Silence`, `Reset`; `Suppress2`, `Unsuppress2`, `RemoveFromService2`, `PlaceInService2`, `Reset2` (with a comment) | §5.8 |
| `Respond` (selectedResponse), `Respond2` (selectedResponse, comment) of a dialog | §5.6.3, §5.6.4 |
| `GetGroupMemberships` (the alarm groups of an alarm) | §5.8.16 |
| `ReadAlarmMetrics`, `ResetAlarmMetrics` (an AlarmMetricsType object) | §9.4 |
| `ConditionRefresh`, `ConditionRefresh2` (Client: server ids; Subscription: its own ids) | §5.5.7, §5.5.8 |

A refused call returns its StatusCode as the error (`errors.Is(err,
ua.StatusBadEventIDUnknown)`). The comment is sent with the first session
locale (`opcua.Locales`, "en-us" by default), because open62541 ignores a
comment without one. For your own filters, `ua.EventFilterBuilder.SelectPaths`
selects BrowsePaths such as `AckedState/Id` (a segment `ns:Name`, e.g.
`2:Temperature` or `AckedState/2:Note`, is a BrowseName of namespace `ns`;
write `0:Name` for a namespace 0 name that itself starts with digits and a colon)
and `SelectConditionID` the ConditionId; `ua.FieldPath` is the WhereClause
operand of a BrowsePath, with the same segments.

The filter also selects BranchId and the Part 9 v1.05 fields SuppressedState,
OutOfServiceState, SilenceState, LatchedState, DialogState, Prompt and
LastResponse (`ConditionEvent.Suppressed`, `OutOfService`, `Silenced`,
`Latched`, `DialogActive`, `Prompt`, `LastResponse`; nil when the server does
not report them). `ev.IsBranch()` tells the event of a condition branch: a
previous occurrence the server keeps until it is acknowledged or confirmed.
Acknowledge and Confirm it with its own EventId like the condition.
It also selects AudibleEnabled, ReAlarmRepeatCount and FirstInGroupFlag
(`ConditionEvent.AudibleEnabled`, `ReAlarmRepeatCount`, `FirstInGroup`).
`ParseConditionEvent` still reads the shorter field lists of earlier filters.

`ReadAlarmMetrics` reads the counters of an AlarmMetricsType object (one
TranslateBrowsePathsToNodeIDs and one Read) and `ResetAlarmMetrics` calls its
Reset method:

```go
m, err := c.ReadAlarmMetrics(ctx, metricsID)
if err == nil {
    log.Printf("%d alarms since %v, %.1f per %d min", m.AlarmCount, m.StartTime, m.CurrentAlarmRate, m.RateMinutes)
}
```

Audit events: `NewAuditConditionEventFilter` selects the AuditConditionEventType
events (who called which condition method, with which arguments and result)
and `ParseAuditConditionEvent` reads them. The server must have auditing on
and grant the session the ReceiveEvents permission. `WithAuditEntryID(ctx,
id)` sets the AuditEntryId of the requests sent with that context, which the
server reports as ClientAuditEntryId:

```go
ctx := opcua.WithAuditEntryID(ctx, "ticket-4711")
if err := c.Suppress2(ctx, alarmID, "maintenance until 14:00"); err != nil {
    log.Fatal(err)
}
```

`WithSpanContext(ctx, sc)` passes a `ua.SpanContextDataType` (a TraceId and
a SpanId) with the requests sent with that context, as the parameter
`SpanContext` of the AdditionalHeader of the RequestHeader (OPC 10000-26
§5.6.4, OPC 10000-4 §7.32). A server with a LogObject records it as the
parent of its records (the TraceContext, §5.6.3); a go-opcua server gives
it to a Method handler as `server.MethodCaller.SpanContext`. A SpanId of 0
is no span and is not sent.

### Monitor Package (Callback-Based)

The `monitor` package provides a higher-level API with callbacks:

```go
import "github.com/otfabric/go-opcua/monitor"

m, err := monitor.NewNodeMonitor(c)
if err != nil {
    log.Fatal(err)
}

// Channel-based
ch := make(chan *monitor.DataChangeMessage, 16)
sub, err := m.ChanSubscribe(ctx, &opcua.SubscriptionParameters{
    Interval: 500 * time.Millisecond,
}, ch,
    "ns=2;s=Temperature",
    "ns=2;s=Pressure",
)

for msg := range ch {
    if msg.Error != nil {
        log.Println(msg.Error)
        continue
    }
    fmt.Printf("%s: %v\n", msg.NodeID, msg.Value)
}
```

Or callback-based. The handler is called on a goroutine of the Subscription,
one message after the other; a panic is recovered and handed to the
`ErrHandler`:

```go
sub, err := m.Subscribe(ctx, &opcua.SubscriptionParameters{
    Interval: 500 * time.Millisecond,
}, func(s *monitor.Subscription, msg *monitor.DataChangeMessage) {
    fmt.Printf("%s: %v\n", msg.NodeID, msg.Value)
},
    "ns=2;s=Temperature",
)
```

`Unsubscribe` waits for the handler: once it has returned nil, the handler does
not run and is not called again, and a channel of `ChanSubscribe` may be closed.
The wait ends with the context of `Unsubscribe`, whose error it then returns.
The handler may call `Unsubscribe` itself. Do not hold a lock in `Unsubscribe`
that the handler takes: both would wait until the context ends.
`NodeMonitor.SetUnsubscribeWait(false)` turns the wait off.

`AddMonitorItems` with a zero-value `monitor.Request.MonitoringMode` defaults to **Reporting**. To disable an item, call `SetMonitoringMode` after create.

---

## Calling Methods

### High-Level Helper

```go
result, err := c.CallMethod(ctx,
    ua.NewNumericNodeID(2, 1001),  // object node ID
    ua.NewNumericNodeID(2, 2001),  // method node ID
    42.0,                           // arguments (auto-wrapped in Variants)
    "hello",
)
if err != nil {
    log.Fatal(err)
}
if result.StatusCode != ua.StatusOK {
    log.Fatal("method failed:", result.StatusCode)
}
for _, v := range result.OutputArguments {
    fmt.Println("output:", v.Value())
}
```

### Low-Level Call

```go
req := &ua.CallMethodRequest{
    ObjectID: ua.NewNumericNodeID(2, 1001),
    MethodID: ua.NewNumericNodeID(2, 2001),
    InputArguments: []*ua.Variant{
        ua.MustVariant(42.0),
        ua.MustVariant("hello"),
    },
}

result, err := c.Call(ctx, req)
```

### Typed calls

Package `uamethod` has generated contracts of Methods of namespace 0
(FileType, FileDirectoryType, RoleSetType, RoleType, ServerType,
TrustListType, ServerConfigurationType, PubSubConfigurationType,
PubSubKeyServiceType, SecurityGroupType, SecurityGroupFolderType, PubSubKeyPushTargetType,
PubSubKeyPushTargetFolderType, PublishSubscribeType, DataSetFolderType,
PubSubConnectionType, WriterGroupType, ReaderGroupType, PubSubStatusType
and PubSubDiagnosticsType; the `gds`, `pubsub/remote`, `pubsub/sks` and
`uafx/fxcm` clients use them): typed inputs and outputs and a call function that checks the outputs against the declaration. A nil
method NodeId calls the declaration of the type, which a server maps to
the Method of the Object (Part 4 §5.12.2.2 in 1.05.06):

```go
out, err := uamethod.CallFileTypeRead(ctx, c, fileObject, nil,
    &uamethod.FileTypeReadInput{FileHandle: h, Length: 4096})
// err: *uamethod.CallError for a Bad result, *uamethod.ArgumentError for outputs that do not match
```

The contracts of the GDS DirectoryType and CertificateDirectoryType (OPC
10000-12 §6.5, §7.9) are in package `gds/gdsmethod`, which `gds.PullClient`
uses. Their NodeIds are in the GDS namespace, so a call names the Method
with the namespace index of the server (`gdsid` has the identifiers); an
ApplicationRecordDataType argument is an `*ua.ExtensionObject`
(`gds.EncodeApplicationRecord`, `gds.DecodeApplicationRecord`):

```go
in := gdsmethod.DirectoryTypeFindApplicationsInput{ApplicationURI: uri}
out, err := gdsmethod.CallDirectoryTypeFindApplications(ctx, c,
    ua.NewNumericNodeID(ns, gdsid.Directory), ua.NewNumericNodeID(ns, gdsid.DirectoryFindApplications), &in)
```

Those of the UAFX Methods (OPC 10000-81) are in package `uafx/fxmethod`
([uafx.md](uafx.md#method-contracts)), and those of the Lock of an Object
(LockingServicesType, OPC 10000-100 §7.5 to §7.8) in package `di/dimethod`:

```go
out, err := dimethod.CallLockingServicesTypeInitLock(ctx, c, lock, initLock,
    &dimethod.LockingServicesTypeInitLockInput{Context: "parameterization"})
// out.InitLockStatus: 0 is OK, -1 E_AlreadyLocked, -2 E_Invalid (Table 68)
```

---

## Files (Part 20)

Package `filetransfer` reads and writes FileType Objects (OPC 10000-20
§4.2) and manages FileDirectoryType Objects (§4.3) of any server. The
Methods are found by their BrowseName under the Object; without them the
declarations of the type are called.

```go
f := filetransfer.NewObject(c, fileObject)
data, err := f.ReadAll(ctx, 16<<20)     // Open(Read), Read to the end, Close; at most 16 MiB (0: 64 MiB)
err = f.WriteAll(ctx, []byte("content")) // Open(Write|EraseExisting), Write, Close
info, err := f.Info(ctx)                 // Size, Writable, OpenCount, MimeType, ...

h, err := f.Open(ctx, ua.OpenFileModeRead)
defer h.Close(ctx)
_, err = io.Copy(os.Stdout, h.Reader(ctx)) // h.Writer(ctx) for a handle opened for writing
```

`Object.Chunk` is the size of each Read and Write call (64 KiB by
default); a server returns at most its MaxByteStringLength per Read. A
Bad result is an `*uamethod.CallError` (`errors.Is(err,
ua.StatusBadNotWritable)` holds).

```go
d := filetransfer.NewDirectory(c, fileSystem)
entries, err := d.Entries(ctx)                 // the directories and files it Organizes
logs, err := d.CreateDirectory(ctx, "logs")
obj, file, err := d.Directory(logs).CreateFile(ctx, "today", true) // opened with Read and Write
newID, err := d.MoveOrCopy(ctx, obj.NodeID(), logs, true, "copy") // copy into logs
err = d.Delete(ctx, logs)
```

## Role management (OPC 10000-18)

Package `rolemgmt` configures the roles of a server through its RoleSet
Object (OPC 10000-18 §4.3): AddRole and RemoveRole (§4.2.2, §4.2.3), the
Properties of a role (§4.4.1) and its Methods AddIdentity, RemoveIdentity,
AddApplication, RemoveApplication, AddEndpoint and RemoveEndpoint (§4.4.5
to §4.4.10). The server requires an encrypted channel and a user with
administrator rights such as the SecurityAdmin role.

```go
rs := rolemgmt.New(c) // Server.ServerCapabilities.RoleSet
roles, err := rs.Roles(ctx)                  // the role Objects, with their BrowseNames
role, err := rs.AddRole(ctx, "Maintainer", "") // "": the namespace the server chooses
err = role.AddIdentity(ctx, &ua.IdentityMappingRuleType{
    CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "bob"})
err = role.AddApplication(ctx, "urn:example:hmi")
err = role.SetApplicationsExclude(ctx, false)  // Applications become an include list
cfg, err := role.Config(ctx)                    // Identities, Applications, Endpoints, ...
err = rs.RemoveRole(ctx, role.NodeID)

observer := rs.Role(ua.RoleObserver.NodeID())   // a well-known role
```

A Bad result is an `*uamethod.CallError` (`errors.Is(err,
ua.StatusBadUserAccessDenied)` holds); a refused Read or Write of a
Property wraps its StatusCode.

---

## Connection State Monitoring

Track connection state changes for monitoring and alerting:

```go
c, _ := opcua.NewClient("opc.tcp://server:4840",
    opcua.AutoReconnect(true),
    opcua.ReconnectInterval(5 * time.Second),
    opcua.WithConnStateHandler(func(state opcua.ConnState) {
        switch state {
        case opcua.Connected:
            log.Println("Connected to server")
        case opcua.Disconnected:
            log.Println("Disconnected — will attempt reconnection")
        case opcua.Reconnecting:
            log.Println("Reconnecting...")
        case opcua.Closed:
            log.Println("Connection closed")
        }
    }),
)
```

### Connection States

| State | Meaning |
|-------|---------|
| `Closed` | Not connected (initial state or permanently closed) |
| `Connecting` | First connection attempt in progress |
| `Connected` | Active session, ready for operations |
| `Disconnected` | Lost connection, also a [session keep-alive](#session-keep-alive) without response (auto-reconnect will trigger) |
| `Reconnecting` | Recovery in progress |

The client closes a connection whose server certificate it no longer accepts,
at a renewal of the SecurityToken or by `SetTrustList`. After that, as after
any security failure, it reads the endpoints of the server before it dials
again and validates the certificate it finds there (OPC 10000-4 §6.7); see the
[security guide](security.md#certificates-of-open-connections).

With `AutoReconnect(true)` (default), reconnect runs Transfer → Republish → Recreate
per subscription, after the session was activated on the new channel or, if
ActivateSession fails, replaced. A connection or session lost again meanwhile
starts it over; the session stays until the server refuses ActivateSession or
has not answered it 10 times in a row, the Republish continues with the message expected next, and a subscription is
recreated only when the server refuses it, or after 10 losses in a row during the
same request. A recreated subscription keeps the publishing mode last set
with `SetPublishingMode` and the triggering links of `SetTriggering`; links the
server refuses make the outcome `SubscriptionRecoveryPartial`.

A server may have another NamespaceArray in a new session (after a restart, for
example). The client reads it again and recreates the monitored items with the
indexes of the same namespace URIs: the NodeId, the DataEncoding and the filter
(TypeDefinitionIds, BrowsePaths, literals, AggregateTypes) of each, from the
array it was created with; an item on a NodeId of `RegisterNodes` is recreated on
the node that was registered. If the server does not have the URI, or the body
of a literal has no Go type, the item is not created on another node: the
subscription reports an error that wraps `errors.ErrNamespaceNotFound` and
`ua.StatusBadNodeIDUnknown`, as for an item the server refuses, and is tried
again until the server has the namespace or the item is removed with `Unmonitor`.
`WatchValues` maps the nodes it reads in the same way. With
`SkipNamespaceUpdate` the indexes stay. The NodeIds that the application keeps
itself (requests, `Node`, the items of `monitor.Subscription`, whose messages
have the NodeId the application gave) are its own to map, for example with
`NodeFromExpandedNodeID` and the NamespaceUri.

Observe outcomes with `WithSubscriptionRecoveryHandler`:

```go
opcua.WithSubscriptionRecoveryHandler(func(ev opcua.SubscriptionRecoveryEvent) {
    log.Printf("sub %d: %s (%s)", ev.SubscriptionID, ev.Outcome, ev.Detail)
})
```

`SubscriptionRecoveryTransferred` means that the client has its subscription and
missed nothing. `SessionReactivated` of the event tells how: when it is set, the
session was activated again with the subscription in it, and nothing was
transferred; otherwise TransferSubscriptions moved it to a new session.

Manual protocol helpers (do not mutate subscription notify channels):

```go
resp, err := c.Republish(ctx, subscriptionID, sequenceNumber)
tr, err := c.TransferSubscriptions(ctx, []uint32{subscriptionID}, false)
```

---

## Session Management

### Session keep-alive

A server terminates a session "if the Client fails to issue a Service request
on the Session" within the revised session timeout, and "Clients shall be
prepared to submit requests in a timely manner to prevent the Session from
closing automatically" (Part 4 §5.7.2.1). A client that `Connect` connected
does so by itself: when its session has had no request for half the revised
session timeout (`Session().RevisedTimeout()`), it reads the State of the
ServerStatus (`i=2259`), the Variable Part 4 §6.7 names for monitoring a
connection without a Subscription. Every request of the session counts,
Publish requests too, so a client in use or with a subscription sends none.

```go
c, _ := opcua.NewClient(endpoint,
    opcua.SessionTimeout(10*time.Minute),
    // keep-alive after 30 s without a request: a dead connection is
    // noticed within 30 s plus the request timeout
    opcua.SessionKeepAlive(30*time.Second),
)
```

- A keep-alive that gets no response within the `RequestTimeout`
  (`Bad_Timeout`) or that the server answers with `Bad_SessionClosed` is
  handled as a lost connection: the state goes to `Disconnected` and, with
  `AutoReconnect`, the client recovers as after a broken connection (new
  secure channel, the session restored or recreated, subscriptions
  transferred). This is how a connection that is gone without being closed,
  a peer that vanished or a network that drops everything, is noticed while
  the client sends nothing else.
- The next keep-alive does not wait for the response to the last one: a server
  may handle the requests of a session in turn, so during a Call that runs for
  longer than the session timeout the session stays open by the keep-alives
  that wait behind it. They follow each other at half the session timeout, also
  with a shorter interval, and each still has the `RequestTimeout`.
- Any other answer, `Bad_UserAccessDenied` for example, changes nothing: the
  server received the request, and that is what keeps the session open. The
  value read is not used.
- An interval at or above the revised session timeout is replaced by half of
  it. `SessionKeepAlive(0)` turns the keep-alive off; a negative interval is
  an error of `NewClient`.
- The keep-alive runs only while the client is `Connected`, from `Connect`
  until `Close`; it sends nothing during a reconnect, after `CloseSession` or
  for a session set up with `Dial`, `CreateSession` and `ActivateSession`.
  It is sent once, without the `RetryPolicy`, and counted by `ClientMetrics`
  as a `Read`.

Neither clause says when a client sends such a request or what it does when
one fails; half the revised timeout and the handling of a failure are this
client's design.

### Server state

`MonitorServerState(interval, handler)`, off by default, has a connected
client read the ServerStatus (`i=2256`) every interval (0: 5 s) and tell the
application when its State changes:

```go
c, _ := opcua.NewClient(endpoint,
    opcua.MonitorServerState(5*time.Second, func(ev opcua.ServerStateEvent) {
        log.Printf("server state %v: %v", ev.Status.State, ev.Status.ShutdownReason)
    }),
)
```

In the state Shutdown the client disconnects ("This ServerState is intended
as an indication to Clients connected to the Server to orderly disconnect
from the Server before the Server completes the shut down", Part 5 §12.6):
it goes to `Disconnected` (it does not wait for the handler) and closes its
session and its secure channel.

- Without `AutoReconnect` it goes to `Closed`.
- With `AutoReconnect` it waits for SecondsTillShutdown (five minutes at
  most, the `ReconnectInterval` at least) and reconnects with a new session,
  to which it has its subscriptions transferred, or in which it creates them
  again. The wait between the attempts doubles, up to 30 s ("slow retry
  logic", Part 5 §6.3.1), until it is connected again; a server it finds
  still in Shutdown it leaves again, without going to `Connected`.
- In every other state, Failed included, it stays connected; the handler is
  told. "The recovery procedure from this situation is vendor-specific"
  (Part 5 §12.6).
- `WaitForEstimatedReturnTime(limit)`, off by default as well, makes the
  reconnect wait for the EstimatedReturnTime of the server (`i=12885`, Part 5
  §6.3.1), but no longer than the limit: after the client has left a server
  in Shutdown, and after a connection to a server that had announced such a
  time is lost. It counts the time from the CurrentTime of the server. It
  includes `MonitorServerState`, every 5 s unless that option is given. A
  server still in Shutdown then, whose time was extended, is left until the
  new one. Without a time, or after it, the client retries as above.
- The handler runs on the goroutine of the application's handlers, as
  `WithConnStateHandler`, one call at a time; the connection monitor does not
  wait for it. It may call `Close`. A read without a response is a lost connection, as a
  keep-alive is.

### Cancelling a request

The end of the context of a call ends the wait for its response only: the
server goes on with the request. `Cancel` asks the server to cancel it, by
its requestHandle (Part 4 §5.7.5):

```go
readCtx, handle := opcua.WithRequestHandle(ctx)
go func() { values, err = c.ReadHistory(readCtx, nodeID, start, end, 0) }()
// ...
n, err := c.Cancel(ctx, handle) // the number of requests the server cancelled
```

Every request sent with the context, or one made from it, has the handle, and
all of them that are outstanding are cancelled; no other request has it. A
request that is cancelled fails with `ua.StatusBadRequestCancelledByClient`
and is not retried by the `RetryPolicy`. A server need not be able to cancel
every request (a go-opcua server cancels Publish requests only, as it answers
every other request before it reads the next one of the session): a count of
0 is no error.

### Changing the user

`Impersonate` gives the session another user identity (ActivateSession, Part 4
§5.7.3.1). The session, its subscriptions and the secure channel stay:

```go
err := c.Impersonate(ctx, opcua.AuthUsername("bob", password))
```

It takes the options that set the identity of `NewClient` (`AuthAnonymous`,
`AuthUsername`, `AuthCertificate` with its key, `AuthIssuedToken`,
`AuthIssuedTokenSource`, `AuthPolicyID`) and no other. The UserTokenPolicy
comes from the endpoints of the CreateSession response that have the security
of the channel; without one for that kind of identity the call fails with
`ua.StatusBadIdentityTokenRejected`. Passwords and tokens are protected and
certificates sign as they do at `Connect`, with the same checks.

- A reconnect activates the new identity, in a new session too, and the token
  of an `AuthIssuedTokenSource` is renewed. A client does not fall back to the
  identity it was configured with. A session the application creates with
  `CreateSession` has the identity of its own configuration.
- When the server refuses the new identity, the call returns its StatusCode
  and the session keeps the one it has.
- Without a response the client cannot tell which identity the session has. It
  handles the connection as lost and the reconnect activates the one the
  session had; a client without `AutoReconnect` closes. The call returns the
  error. This includes the end of its context while it waits.
- A server evaluates the permissions of the monitored items again and may
  interrupt subscriptions. Whether it lets a session change its user at all is
  up to it (`ua.StatusBadIdentityChangeNotSupported`).
- A password or a token that an ECC policy protects needs an ephemeral key of
  the server. A session without one is first activated once more as it is, to
  get the key (Part 6 §6.8.2).

### Session Transfer

Detach a session from one channel and reattach it to another:

```go
// Detach from current client
session, err := c1.DetachSession(ctx)
if err != nil {
    log.Fatal(err)
}

// Create new client with channel only
c2, _ := opcua.NewClient(endpoint, opts...)
c2.Dial(ctx)

// Reattach session
err = c2.ActivateSession(ctx, session)
```

This is useful for failover scenarios or migrating between connections.

---

## Historical Access

High-level helpers page raw history for you:

```go
// Up to 100 values, following continuation points; 0 reads the whole range
values, err := c.ReadHistory(ctx, nodeID, start, end, 100)

// All pages via Go 1.23 iterator
for dv, err := range c.ReadHistoryAll(ctx, nodeID, start, end) {
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(dv.SourceTimestamp, dv.Value.Value())
}
```

Low-level `HistoryReadRawModified` / `HistoryReadProcessed` / `HistoryReadAtTime` and the
HistoryUpdate helpers accept full details and continuation points. Against go-opcua servers
with the default `*Historian`, raw/modified/at-time/processed and data update/delete paths
are available after `SetHistorian` + `EnableNode`.

Both follow continuation points: `ReadHistory` until it has `maxValues` values, and
then releases the continuation point the server still holds; `ReadHistoryAll` as the
loop asks for more, releasing the outstanding point when the loop breaks early or `ctx`
is done (the iteration then ends with `ctx.Err()`). `Good_NoData` is an empty result,
a Bad status of the node is the error (a `ua.StatusCode`).

Historical events are read with `ReadEventHistory` / `ReadEventHistoryAll` or the
low-level `HistoryReadEvent` (an `EventFilter` selects the fields and filters the
events) and changed with `HistoryUpdateEvents` / `HistoryDeleteEvents`; go-opcua servers
serve them on the notifiers they historize (`EnableEventHistory`). The helpers page and
release like the value helpers; a start after the end reads newest first (Part 11
§6.5.2), and one of the two may be zero when a maximum or page size is given:

```go
filter := ua.NewEventFilter().
    Select("EventId", "Time", "Message", "Severity").
    SelectPaths("2:Temperature"). // "ns:Name" segments name other namespaces
    Build()

// Up to 50 events, newest first
events, err := c.ReadEventHistory(ctx, notifier, end, start, filter, 50)

// Every event of the range, 100 per HistoryRead
for ev, err := range c.ReadEventHistoryAll(ctx, notifier, start, end, filter, 100) {
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(ev.EventFields[1].Value(), ev.EventFields[2].Value())
}
```

With `HistoryReadEvent` the continuation points are the caller's; release the one of a
read it does not finish with `HistoryReleaseContinuationPoints`:

```go
d := &ua.ReadEventDetails{
    StartTime:        start, // two of StartTime, EndTime, NumValuesPerNode (Part 11 §6.5.2)
    EndTime:          end,
    NumValuesPerNode: 100,
    Filter:           ua.NewEventFilter().Select("EventId", "Time", "Message", "Severity").Build(),
}
var cp []byte
for {
    resp, err := c.HistoryReadEvent(ctx, []*ua.HistoryReadValueID{{NodeID: notifier, ContinuationPoint: cp}}, d)
    if err != nil {
        log.Fatal(err)
    }
    r := resp.Results[0] // Good, Good_NoData, or a Bad status of the node
    if he, ok := r.HistoryData.Value.(*ua.HistoryEvent); ok {
        for _, ev := range he.Events {
            fmt.Println(ev.EventFields[1].Value(), ev.EventFields[2].Value())
        }
    }
    if cp = r.ContinuationPoint; len(cp) == 0 {
        break
    }
}
```

A loop that stops before the last page frees the point on the server (Part 4 §5.11.3):

```go
st, err := c.HistoryReleaseContinuationPoints(ctx, d, &ua.HistoryReadValueID{NodeID: notifier, ContinuationPoint: cp})
// st[0]: Good, or Bad_ContinuationPointInvalid for a point already used, released or of another session
```

Annotations (Part 11 §6.6.6) of a node with the Annotations Property (§5.1.2) are
written with `UpdateAnnotations` (UpdateStructureDataDetails, §6.9.3) and read with
`ReadAnnotations` (ReadAnnotationDataDetails, §6.5.6); `HistoryUpdateStructureData`
and `HistoryReadAnnotations` take the full details. The time of a
`HistoryAnnotation` is the SourceTimestamp the server identifies it by:

```go
ops, err := c.UpdateAnnotations(ctx, nodeID, ua.PerformUpdateTypeInsert, opcua.HistoryAnnotation{
    Time:       sampleTime,
    Annotation: &ua.Annotation{Message: "sensor recalibrated", UserName: "olivia", AnnotationTime: time.Now()},
})
// ops[0]: Good_EntryInserted, or Bad_EntryExists for a time with one
notes, err := c.ReadAnnotations(ctx, nodeID, sampleTime, otherTime)
// one per time in order; notes[1].Status Bad_NoData and a nil Annotation for a time without one
_, err = c.UpdateAnnotations(ctx, nodeID, ua.PerformUpdateTypeRemove, opcua.HistoryAnnotation{Time: sampleTime})
```

A Bad status of the node, such as `Bad_HistoryOperationUnsupported` for a node without
Annotations, is the error. A raw read (`HistoryReadRawModified`) of the Annotations
Property returns the Annotations of a range; the processed Aggregate AnnotationCount
counts them per interval.

Peer-proven history is raw HistoryRead (`history.read.raw`) in both directions with all seven
peers, and its continuation points (`history.read.continuation`) in both directions with all
of them but the asyncua server, which returns none (see [INTEROP.md](../INTEROP.md)).

IndexRange on current Values uses the same NumericRange grammar as servers:
`"i"`, `"i:j"`, or multi-dimensional `"a:b,c:d"` via `ReadItem.IndexRange` / `ReadMulti`.

---

## Lifecycle and concurrency

- Own the client: `NewClient` → `Connect` → use → `Close`. Do not reuse after `Close`.
- One connected `*Client` is safe for concurrent ordinary service calls (see race tests).
- State, recovery and server-state handlers run in order on one goroutine of the client that the client never waits for; a blocking handler delays only the other handlers, whose events beyond 64 are dropped and counted. Each subscription delivers from a queue of its own.
- Auto-reconnect is enabled by default; watch `ConnState` / recovery handlers if the app must react to session rebuilds.

Internals (atomics, mutexes) are described in [architecture.md](architecture.md). Caller-facing contracts are also summarized in [API.md](../API.md).

## Certificate Management (GDS Push)

Package `gds` manages the certificates of a server by the push model of
Part 12 §7 — a go-opcua server with `server.WithPushManagement`, open62541
(UA_ENABLE_GDS_PUSHMANAGEMENT), UA-.NETStandard or node-opcua. The client
needs a session with the SecurityAdmin role over SignAndEncrypt:

```go
c, _ := opcua.NewClient(endpoint,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), // SignAndEncrypt
    opcua.Certificate(cert), opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCert),
    opcua.AuthUsername("secadmin", password),
)
_ = c.Connect(ctx)
g := gds.New(c)

// Trust list of the DefaultApplicationGroup (Part 12 §7.8.2).
tl, _ := g.ReadTrustList(ctx, ua.TrustListMasksAll)
tl.TrustedCertificates = append(tl.TrustedCertificates, newClientCA)
required, _ := g.WriteTrustList(ctx, tl)     // Open, Write, CloseAndUpdate
if required {
    _ = g.ApplyChanges(ctx) // or CancelChanges
}

// Or one trusted certificate at a time, without a transaction in progress
// (Part 12 §7.8.2.6, §7.8.2.7). CA certificates go with WriteTrustList.
_ = g.AddCertificate(ctx, peerCert, true)
_ = g.ApplyChanges(ctx)
_ = g.RemoveCertificate(ctx, gds.Thumbprint(oldCert), true)
_ = g.ApplyChanges(ctx)

// A new application instance certificate (Part 12 §7.10.5, §7.10.10). The
// server validates it with its trust list, which needs the CA first.
tl.TrustedCertificates = append(tl.TrustedCertificates, myCA.Cert)
tl.TrustedCrls = append(tl.TrustedCrls, myCA.CRL)
_, _ = g.WriteTrustList(ctx, tl)
csr, _ := g.CreateSigningRequest(ctx, &gds.SigningRequest{
    CertificateType: gds.RsaSha256ApplicationCertificateType,
})
issued := myCA.Sign(csr)
required, _ = g.UpdateCertificate(ctx, &gds.CertificateUpdate{
    CertificateType:    gds.RsaSha256ApplicationCertificateType,
    Certificate:        issued,
    IssuerCertificates: [][]byte{myCA.Cert}, // for servers before 1.05
})
if required {
    _ = g.ApplyChanges(ctx) // or CancelChanges
}
rejected, _ := g.GetRejectedList(ctx)
props, _ := g.Properties(ctx) // SupportedPrivateKeyFormats, MaxTrustListSize, CertificateTypes, …

// Part 12 1.05 (§7.10): what the server uses, a self-signed certificate (for
// an empty slot), the diagnostics of the last transaction, back to the
// defaults.
types, certs, _ := g.GetCertificates(ctx, gds.DefaultHTTPSGroup)
_ = g.DeleteCertificate(ctx, gds.DefaultHTTPSGroup, gds.HTTPSCertificateType)
tlsCert, _ := g.CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{
    CertificateGroup: gds.DefaultHTTPSGroup,
    SubjectName:      "CN=myserver.example.com/O=example",
    DNSNames:         []string{"myserver.example.com"},
    LifetimeInDays:   365, // from a day ago; less than 2 is Bad_NotSupported
})
_ = g.ApplyChanges(ctx)
diag, _ := g.TransactionDiagnostics(ctx) // Result (Bad_OutOfService: no transaction yet, Bad_InvalidState: in progress), …

// Delete a certificate (it goes at ApplyChanges; a server refuses to delete
// the one its endpoints use) and fill the slot again in the same transaction.
_ = g.DeleteCertificate(ctx, gds.DefaultApplicationGroup, gds.EccNistP256ApplicationCertificateType)
_, _ = g.CreateSelfSignedCertificate(ctx, &gds.SelfSignedCertificate{
    CertificateType: gds.EccNistP256ApplicationCertificateType,
    SubjectName:     "CN=myserver/O=example",
    DNSNames:        []string{"myserver.example.com"},
    LifetimeInDays:  365,
})
_ = g.ApplyChanges(ctx)

// The certificate groups of the server, the defaults and its own, with
// their TrustLists.
groups, _ := g.CertificateGroups(ctx)
for _, cg := range groups {
    tl, _ := g.WithTrustList(cg.TrustList).ReadTrustList(ctx, ua.TrustListMasksAll)
    _ = tl
}
_ = g.ResetToServerDefaults(ctx)

// The trust lists of the DefaultUserTokenGroup and the DefaultHttpsGroup.
_ = g.WithTrustList(gds.UserTokenTrustList).AddCertificate(ctx, userCert, true)
_ = g.ApplyChanges(ctx)

// A new key with its certificate as PKCS #12; the server knows the password.
pfx, _ := uapolicy.EncodePFX(newKey, [][]byte{issued, myCA.Cert}, password)
_, _ = g.UpdateCertificate(ctx, &gds.CertificateUpdate{
    CertificateType: gds.RsaSha256ApplicationCertificateType,
    Certificate:     issued, PrivateKeyFormat: "PFX", PrivateKey: pfx,
})
```

The KeyCredentials a server uses for brokers and authorization services (Part 12
§8.6) are in its KeyCredentialConfiguration folder:

```go
cred, _ := g.CreateKeyCredential(ctx, "broker", "urn:plant:broker",
    pubsub.ProfileMQTTUserName, []string{"mqtts://broker.example.com"})
_ = g.UpdateKeyCredential(ctx, cred, &gds.KeyCredentialUpdate{
    CredentialID: "line1", Secret: secret,
    Encrypt: true, // with the key of GetEncryptingKey, in addition to the channel
})
_ = g.DeleteKeyCredential(ctx, cred)
```

UpdateCertificate, CreateSigningRequest and the Methods of the KeyCredentials need an
encrypted channel (Part 12 §7.10.5, §7.10.10, §8.6.3, §8.6.6 to §8.6.8): SignAndEncrypt, or
opc.https with a security policy. On another one they fail with `gds.ErrNotEncrypted`, and
nothing is sent. A key with a password or an encrypted secret is no substitute. This
library's server refuses such calls too.

A method that fails returns a `*gds.Error` with the method name and the
status (`errors.Is(err, ua.StatusBadUserAccessDenied)`). The methods are found
by BrowseName under the ServerConfiguration object, so servers with other
NodeIds work too; `Client.WithTrustList` (or the `Client.TrustList` field)
selects another certificate group's TrustList. `EncodeTrustList` / `DecodeTrustList` are the file format.
`Thumbprint` is the upper-case hexadecimal SHA-1 that every tested server
accepts (UA-.NETStandard compares the case).

Peers differ in details: open62541 1.5.11 serves the methods to any session on a
SignAndEncrypt channel and answers ApplyChanges without a pending change with
`Bad_NothingToDo` (as node-opcua and, since v1.43.0, go-opcua, Part 12 §7.10.9), and the endpoints of UA-.NETStandard and
node-opcua carry the issuer chain after the certificate. Of the Part 12 1.05
additions, UA-.NETStandard serves GetCertificates, the TransactionDiagnostics,
the HTTPS and UserToken trust lists, PFX keys and the alarms, and refuses
CreateSelfSignedCertificate for an occupied slot (`Bad_InvalidState`: it wants
DeleteCertificate first), as this library's server does since v1.43.0. It serves DeleteCertificate but refuses to delete
its only application certificate, at once, with `Bad_InvalidState`; this
library's server accepts the deletion and refuses it at ApplyChanges.
open62541 1.5.11 serves the UserToken trust list only, node-opcua 2.198.5 that and GetCertificates. See the interop ledgers.

The pull model is described in the next section.

## Certificate Management (GDS Pull)

`gds.PullClient` talks to a Global Discovery Server by the pull model of
Part 12 (§6, §7.9) — a go-opcua `gds/gdsserver` or any other GDS. It
finds the GDS namespace itself and wraps every Directory and
CertificateDirectory method (RegisterApplication, QueryServers,
StartSigningRequest, StartNewKeyPairRequest, FinishRequest,
RevokeCertificate, GetTrustList, CheckRevocationStatus, ...). `Enroll` does
the whole exchange: it finds or registers the application, asks for a
certificate, waits until the GDS issues it and reads the trust list:

```go
pc := gds.NewPullClient(c) // a session over SignAndEncrypt
e, err := pc.Enroll(ctx, &gds.EnrollRequest{
    Record:          &gds.ApplicationRecord{ApplicationURI: uri, ApplicationType: ua.ApplicationTypeClient, ApplicationNames: names, ProductURI: product},
    CertificateType: gds.EccNistP256ApplicationCertificateType,
    Key:             key, // nil: the GDS generates the key
})
opts, err := e.ClientOptions()   // certificate, key and trust list with its CRLs for opcua.NewClient
sopts := e.ServerOptions()       // ApplicationIdentity and push management with the trust list
```

The client refuses a server certificate the trust list revokes, or whose CA
has no current revocation list in it
([security guide](security.md#trust-list-with-revocation-client)). Revocation
lists expire, so a client that keeps running pulls the list again:

```go
tl, err := pc.ReadTrustList(ctx, e.ApplicationID, nil)
err = client.SetTrustList(tl)    // a connection to a revoked server is closed
err = srv.SetClientTrustList(tl) // the same for a server and its clients
```

Do this periodically and before a nextUpdate passes: the certificate of the
server is validated again at every renewal of the SecurityToken, and a list
that has expired by then ends the connection, also when the GDS cannot be
reached ([security guide](security.md#certificates-of-open-connections)).

Registering needs the DiscoveryAdmin role and a certificate request the
CertificateAuthorityAdmin role, or a session of the application itself.
StartSigningRequest, StartNewKeyPairRequest and FinishRequest need an encrypted channel
(Part 12 §7.9.3 to §7.9.5); on another one they and `Enroll` fail with
`gds.ErrNotEncrypted` before anything is sent.
`WaitForCertificate` polls FinishRequest (`DefaultPollInterval`) while the
request waits for approval. See [examples/gds-pull](../examples/gds-pull/main.go).
The outputs are checked against the contracts of `gds/gdsmethod`: more
outputs than declared, or one of another built-in type or ValueRank, is an
error wrapping an `*uamethod.ArgumentError` (OPC 10000-4 §5.12.2.2). A
null Variant is the null or empty value, as before the contracts, except
where a value is needed: the Boolean of GetCertificateStatus and the record
of GetApplication.

`NewCertificateRequest` makes a request for a key of any certificate type
(RSA, NIST and Brainpool ECDSA, Ed25519, Ed448). A key the GDS generates
comes as PEM (encrypted when a password is given) or as PFX with the
certificate and its issuer; `DecodePrivateKey` reads both, and `Enroll`
takes the format and password:

```go
e, err := pc.Enroll(ctx, &gds.EnrollRequest{
    ApplicationID:      appID,
    PrivateKeyFormat:   gds.PrivateKeyFormatPFX,
    PrivateKeyPassword: password,
})
```

A server application asks for a TLS certificate in the DefaultHttpsGroup
(`CertificateGroup` of the request, the group's NodeId from
`GetCertificateGroups`) and reads the issuers of user certificates from the
trust list of the DefaultUserTokenGroup. The pull model is verified against
the Global Discovery Server of UA-.NETStandard 2.0.4.

---

## Error Handling

OPC-UA exposes **Go errors** (connection/session/config) and **wire `ua.StatusCode`**
(per-item service outcomes). They are not interchangeable — see the canonical guide
[ERRORS.md](../ERRORS.md).

```go
import (
    "errors"

    opcuaerrors "github.com/otfabric/go-opcua/errors"
    "github.com/otfabric/go-opcua/ua"
)

if err := c.Connect(ctx); err != nil {
    if errors.Is(err, opcuaerrors.ErrNotConnected) {
        // Handle disconnection / connect failure
    }
    return err
}

dv, err := c.ReadValue(ctx, nodeID)
if err != nil {
    return err // client/transport failure
}
if dv.Status != ua.StatusOK {
    // Server item status — not the same as a Go sentinel
    return dv.Status
}
```

### Retries and requests with an unknown outcome

`WithRetryPolicy` sends failed requests again, by default none:

```go
opcua.WithRetryPolicy(opcua.ExponentialBackoff(200*time.Millisecond, 5*time.Second, 4))
```

When the connection is lost, or a request times out, after it was sent, the
client cannot know whether the server carried it out. A request that only reads
is sent again. One that changes something at the server (Write, Call,
HistoryUpdate, AddNodes and the others listed in
[ERRORS.md](../ERRORS.md#outcome-of-a-request)) is not: a Method would run
twice. The error then matches `errors.ErrOutcomeUnknown`, besides what it
matches otherwise (`io.EOF`, `ua.StatusBadTimeout`, `context.Canceled`), with
and without a policy:

```go
status, err := c.WriteValue(ctx, nodeID, value)
switch {
case errors.Is(err, opcuaerrors.ErrOutcomeUnknown):
    // The server may have written the value: read it back before writing again.
case err != nil:
    // Not written.
}
```

Such a request is still retried when it certainly was not carried out: the
client had no connection to send it on, or the server refused it as a whole
(`Bad_SessionIdInvalid`, `Bad_TcpServerTooBusy`). `RetryUnknownOutcome(true)`
makes the policy apply to all requests alike, as before v1.98.0; use it only when
each of them may be carried out more than once. A policy also repeats a refusal
that will not change, such as `Bad_UserAccessDenied`: a `RetryPolicy` of your own
can tell them apart. The built-in backoff has no jitter.

### Common Status Codes

| Code | Meaning |
|------|---------|
| `StatusOK` | Success |
| `StatusBadNodeIDUnknown` | Node does not exist |
| `StatusBadAttributeIDInvalid` | Attribute not supported |
| `StatusBadUserAccessDenied` | Insufficient permissions |
| `StatusBadTimeout` | Operation timed out |
| `StatusBadSessionIDInvalid` | Session expired or invalid |
| `StatusBadSecureChannelIDInvalid` | Channel needs renewal |

---

## Complete Example

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/otfabric/go-opcua"
    "github.com/otfabric/go-opcua/ua"
)

func main() {
    ctx := context.Background()

    c, err := opcua.NewClient("opc.tcp://localhost:4840",
        opcua.InsecureNoSecurity(), // a local test server; see docs/security.md
        opcua.AutoReconnect(true),
        opcua.ReconnectInterval(5 * time.Second),
        opcua.WithConnStateHandler(func(s opcua.ConnState) {
            log.Printf("State: %s", s)
        }),
    )
    if err != nil {
        log.Fatal(err)
    }
    if err := c.Connect(ctx); err != nil {
        log.Fatal(err)
    }
    defer c.Close(ctx)

    // Read server time
    dv, err := c.ReadValue(ctx, ua.NewNumericNodeID(0, 2258))
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("Server time:", dv.Value.Value())

    // Subscribe to value changes
    sub, notifyCh, err := c.NewSubscription().
        Interval(500 * time.Millisecond).
        Monitor(ua.NewNumericNodeID(2, 1001)).
        Start(ctx)
    if err != nil {
        log.Fatal(err)
    }
    defer sub.Cancel(ctx)

    for msg := range notifyCh {
        if msg.Error != nil {
            log.Println("error:", msg.Error)
            continue
        }
        if dcn, ok := msg.Value.(*ua.DataChangeNotification); ok {
            for _, item := range dcn.MonitoredItems {
                fmt.Printf("Value changed: %v\n", item.Value.Value.Value())
            }
        }
    }
}
```
