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

### After it, and after the binary codec was reworked

The same load in three rounds, the servers in turn, 10 s measured each (load 4 to
14). "Before" is go-opcua v1.96.4 again, "data-change path" has the changes of
the server alone, "with the codec" those of `ua` and `uasc` too.

| Server | Security | CPU | RSS | Changes/s per client, least and most |
|---|---|---|---|---|
| go-opcua, before | None | 95.1 %, 95.3 %, 71.8 % | 291 to 301 MB | 14136 to 15115 |
| go-opcua, data-change path | None | 15.5 %, 13.8 %, 17.3 % | 293 to 300 MB | 15104 to 15118 |
| go-opcua, with the codec | None | 6.9 %, 7.2 %, 9.4 % | 273 to 288 MB | 15115 to 15118 |
| awcullen/opcua | None | 9.6 %, 10.1 %, 11.0 % | 353 to 383 MB | 15117 to 15119 |
| go-opcua, before | SignAndEncrypt | 95.5 %, 75.3 %, 98.2 % | 287 to 290 MB | 14530 to 15116 |
| go-opcua, data-change path | SignAndEncrypt | 13.7 %, 20.4 %, 15.8 % | 292 to 305 MB | 15115 to 15118 |
| go-opcua, with the codec | SignAndEncrypt | 6.7 %, 9.8 %, 8.4 % | 273 to 278 MB | 15116 to 15119 |
| awcullen/opcua | SignAndEncrypt | 10.1 %, 12.3 %, 10.7 % | 373 to 381 MB | 15116 to 15119 |
