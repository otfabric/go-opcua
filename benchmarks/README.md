# Benchmarks

Load tests that compare go-opcua with other OPC UA stacks. This directory is a
Go module of its own, so that the library does not depend on what it is compared
with; `go build ./...`, `make lint`, `make test` and the coverage gates of the
repository do not enter it. It uses the library of the working tree
(`replace github.com/otfabric/go-opcua => ../`).

## datachange

The data-change path of a server: many Variables that all change at every tick,
each monitored by every client.

- The address space has `-objects` Objects of 28 Variables: 26 Double, 1 Int32
  and 1 String.
- Every `-tick` all of them get a new value: with `Node.SetAttribute` and
  `Server.ChangeNotification` in go-opcua, with `VariableNode.SetValue` in
  [awcullen/opcua](https://github.com/awcullen/opcua), which polls.
- Each of `-clients` clients monitors everything, with the sampling and the
  publishing interval of the tick and QueueSize 1.
- The server is a process of its own, and so are the clients, which are the
  go-opcua client for both servers.

```sh
cd benchmarks
go run ./datachange                      # both servers, SecurityPolicy None
go run ./datachange -secure              # Basic256Sha256, SignAndEncrypt
go run ./datachange -impl go-opcua -cpuprofile cpu.pprof -allocprofile allocs.pprof
```

`-repeat` runs the servers in turn several times. The table has the CPU time of the
server process per second of wall time (100 % is
one core), its resident memory at the end, and the value changes each client
received per second beside those that were made. `-h` lists all flags. It needs a
Unix system (`getrusage`, `ps`).

The numbers depend on the machine and on what else runs on it. Compare runs made
in turn on the same machine, never with a table from another one.

### Before the data-change path was reworked

go-opcua v1.96.4 (b61fd35e) and awcullen/opcua v1.5.0, 540 Objects (15,120
Variables), a tick of 1 s, 3 clients, 15 s measured; Apple silicon with 8 cores,
Go 1.27.5, with other work on the machine (load 11 to 13):

| Server | Security | CPU | RSS | Changes/s per client | Expected |
|---|---|---|---|---|---|
| go-opcua | None | 109.0 % | 292 MB | 13900, 14236, 14206 | 15120 |
| awcullen/opcua | None | 12.9 % | 359 MB | 15119, 15119, 15119 | 15120 |
| go-opcua | SignAndEncrypt | 110.5 % | 284 MB | 13727, 14279, 14146 | 15120 |
| awcullen/opcua | SignAndEncrypt | 11.3 % | 359 MB | 15119, 15119, 15119 | 15120 |
