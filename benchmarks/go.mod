// The benchmarks that compare this library with other implementations. A module
// of its own: the library does not depend on them.
module github.com/otfabric/go-opcua/benchmarks

go 1.26.0

require (
	github.com/awcullen/opcua v1.5.0
	github.com/otfabric/go-opcua v0.0.0
)

require (
	github.com/ProtonMail/go-crypto v1.5.2 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/djherbis/buffer v1.2.1 // indirect
	github.com/gammazero/deque v1.2.6 // indirect
	github.com/gammazero/workerpool v1.3.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jpillora/backoff v1.1.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/otfabric/go-opcua => ../
