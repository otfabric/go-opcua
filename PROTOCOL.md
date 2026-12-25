# OPC UA protocol introduction

For readers who do not know OPC UA yet. It explains the words and the shape
of the protocol that the other documents of `go-opcua` assume. It does not
replace the OPC UA specification.

## What it is

OPC UA, the Unified Architecture, is a general way to exchange data between
machines, control systems and business software. The OPC Foundation publishes
it, and it is also IEC 62541. It succeeded the older OPC, which needed
Windows.

It has more to offer than a protocol that moves numbers. A server describes
its data: names, types, units, relations and the methods one can call. Client
software can find its way in a server it has never seen. Industry groups
define standard models on top, the **companion specifications**.

`go-opcua` implements client, server and PubSub;
[LIMITATIONS.md](LIMITATIONS.md) lists what it does not do.

## Roles and data model

A **server** has the data: a PLC, a machine, a gateway. A **client** reads
and writes them: a control system, a database, a dashboard. With **PubSub**,
publishers send to any number of subscribers without a session.

All data of a server are its **address space**: **nodes** joined by
**references**.

| Node class | Example |
|---|---|
| Object | a boiler, a folder |
| Variable | its temperature |
| Method | start the boiler |
| ObjectType, DataType | what every boiler has, what a recipe looks like |

A **NodeId** names a node: `ns=2;s=Boiler1.Temperature` is the text
identifier `Boiler1.Temperature` in namespace 2. The number of a namespace
can differ between servers, or after a restart. Its URI stays the same, so
store that. A value always comes with a **status code** and a **timestamp**.

## On the wire

```text
TCP port 4840, opc.tcp://
  └─ UA TCP              Hello, Acknowledge, chunks
       └─ secure channel      signing and encryption
            └─ session             the user, and what belongs to them
                 └─ services            Read, Write, Browse, Call, Publish
```

| Layer | Role | Package |
|---|---|---|
| UA TCP | connection and chunks | `uacp` |
| Secure channel | keys, signing, encryption | `uasc`, `uapolicy` |
| Types and encoding | every structure of the services | `ua` |
| Roles | client, server | `opcua` (module root), `server` |
| Subscriptions | a simpler interface to them | `monitor` |
| PubSub | messages over UDP, Ethernet, MQTT or AMQP | `pubsub` |

## A typical exchange

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: GetEndpoints
    S-->>C: addresses, security, ways to log in
    C->>S: open secure channel
    S-->>C: channel
    C->>S: CreateSession, ActivateSession (user)
    S-->>C: session
    C->>S: Browse, Read
    S-->>C: nodes, values
    C->>S: CreateSubscription, CreateMonitoredItems
    S-->>C: accepted
    C->>S: Publish (waits)
    S-->>C: notification: the temperature changed
```

- The client does not poll values. It puts **monitored items** in a
  **subscription** and the server reports changes.
- The client sends Publish requests in advance, and the server keeps them
  until there is something to report. This works without the server opening a
  connection.
- On the first connection to a secure server, the server usually refuses the
  client's certificate until somebody there trusts it.

## Terms

| Term | Meaning |
|---|---|
| Endpoint | an address with one choice of security |
| Address space | all nodes of a server |
| NodeId, namespace | the name of a node, and the area in which it is unique |
| BrowseName, DisplayName | the name for programs, and the one for people |
| Subscription, monitored item | the delivery of changes, and one thing watched |
| Sampling, publishing interval | how often the server looks, and how often it reports |
| Security policy | the set of algorithms, such as `Basic256Sha256` |
| Security mode | None, Sign, or SignAndEncrypt |
| Companion specification | a standard model for one kind of machine |
| Discovery server, GDS | a server that lists others, and one that also manages certificates |

## Security

Security is built in and can be switched off. The secure channel signs and
encrypts with certificates of both applications, and the session identifies
the user: anonymous, name and password, or a certificate. The policy `None`
protects nothing and is still found often. Old policies based on SHA-1 are
deprecated. [SECURITY.md](SECURITY.md) and
[docs/security.md](docs/security.md) have the settings of this library.

## What to read next

- [README.md](README.md): install and quick start
- [docs/client-guide.md](docs/client-guide.md) and [docs/server-guide.md](docs/server-guide.md)
- [docs/pubsub.md](docs/pubsub.md): publishers and subscribers
- [LIMITATIONS.md](LIMITATIONS.md): what is not implemented
- the specification, free to read at
  [reference.opcfoundation.org](https://reference.opcfoundation.org/); start
  with Part 1
