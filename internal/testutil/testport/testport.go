// SPDX-License-Identifier: MIT

// Package testport hands out TCP and UDP ports for tests that must configure
// a fixed port (a PubSub connection URL, a port Docker publishes) instead of
// binding port 0.
//
// A port found by binding port 0 and closing the socket is taken from the
// kernel's ephemeral range, which every outgoing socket of every process
// draws from as well; with packages running in parallel another socket may
// take it before the test binds it. These ports come from a range outside
// the ephemeral ranges of Linux (32768-60999 by default, the configured
// range when it reaches lower), macOS and Windows (49152-65535), are free on
// IPv4 and IPv6 when handed out, are never handed out twice in one process, and
// not to another process on the host that uses this package (a package tested
// beside this one, the child of a crash test) while the test runs.
//
// A port that is free when it is handed out can still be taken before the
// test binds it. Where the test binds the port itself, BindUDP and BindTCP
// close that gap: they bind first and pick another port when the bind finds
// it taken, before anything else has been told the port.
package testport

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

const (
	lowPort  = 20000
	highPort = 32000 // exclusive

	// bindAttempts bounds the ports BindUDP and BindTCP try.
	bindAttempts = 20

	// staleAfter is the age of a reservation that its process left behind.
	staleAfter = 30 * time.Minute
)

// reservations is the directory with a file for each port that a test of any
// process on this host has.
var reservations = filepath.Join(os.TempDir(), "go-opcua-testport")

var (
	mu   sync.Mutex
	used = map[int]bool{}

	// ephemeralLow and ephemeralHigh are the kernel's ephemeral port range
	// (inclusive), 0 if unknown.
	ephemeralOnce               sync.Once
	ephemeralLow, ephemeralHigh int
)

// UDP returns a UDP port that is free on 127.0.0.1 and on the IPv4 and IPv6
// wildcard addresses. It fails the test if it finds none.
func UDP(tb testing.TB) int {
	tb.Helper()
	return pick(tb, "udp", freeUDP)
}

// TCP returns a TCP port that is free on 127.0.0.1 and on the IPv4 and IPv6
// wildcard addresses (where Docker publishes container ports). It fails the
// test if it finds none.
func TCP(tb testing.TB) int {
	tb.Helper()
	return pick(tb, "tcp", freeTCP)
}

// BindUDP calls bind with UDP ports of UDP until bind returns nil, and
// returns that port. bind binds the port and keeps it; when its error is
// InUse (another socket took the port after it was found free)
// the next port is tried, any other error fails the test.
func BindUDP(tb testing.TB, bind func(port int) error) int {
	tb.Helper()
	return bindRetry(tb, "udp", UDP, bind)
}

// BindTCP is BindUDP for TCP ports.
func BindTCP(tb testing.TB, bind func(port int) error) int {
	tb.Helper()
	return bindRetry(tb, "tcp", TCP, bind)
}

func bindRetry(tb testing.TB, proto string, next func(testing.TB) int, bind func(int) error) int {
	tb.Helper()
	var err error
	for range bindAttempts {
		p := next(tb)
		if err = bind(p); err == nil {
			return p
		}
		if !InUse(err) {
			tb.Fatalf("testport: bind %s port %d: %v", proto, p, err)
		}
	}
	tb.Fatalf("testport: no %s port could be bound in %d attempts: %v", proto, bindAttempts, err)
	return 0
}

// pick returns a port of the range that free reports free and that was not
// handed out before. TCP and UDP share the bookkeeping, so a test never gets
// the same number for both.
func pick(tb testing.TB, proto string, free func(int) bool) int {
	tb.Helper()
	ephemeralOnce.Do(func() { ephemeralLow, ephemeralHigh = ephemeralRange() })
	mu.Lock()
	defer mu.Unlock()
	ok := func(p int) bool {
		if used[p] || ephemeral(p) || !reserve(tb, reservations, p) {
			return false
		}
		used[p] = true
		return free(p)
	}
	for range 400 {
		if p := lowPort + rand.IntN(highPort-lowPort); ok(p) {
			return p
		}
	}
	// Most of the range is handed out (a long -count run) or taken: look
	// at every port before giving up.
	start := rand.IntN(highPort - lowPort)
	for i := range highPort - lowPort {
		if p := lowPort + (start+i)%(highPort-lowPort); ok(p) {
			return p
		}
	}
	tb.Fatalf("testport: no free %s port", proto)
	return 0
}

// reserve takes port p from the tests of other processes until tb ends. It is
// false if one of them has it. Without a directory to write to nothing is
// reserved.
func reserve(tb testing.TB, dir string, p int) bool {
	if os.MkdirAll(dir, 0o777) != nil {
		return true
	}
	file := filepath.Join(dir, strconv.Itoa(p))
	if st, err := os.Stat(file); err == nil && time.Since(st.ModTime()) > staleAfter {
		_ = os.Remove(file)
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return !errors.Is(err, os.ErrExist)
	}
	_ = f.Close()
	cleanup.Register(tb, func() { _ = os.Remove(file) })
	return true
}

// ephemeral reports whether p is in the kernel's ephemeral range. When that
// range covers all of lowPort-highPort nothing is excluded.
func ephemeral(p int) bool {
	if ephemeralLow == 0 || (ephemeralLow <= lowPort && ephemeralHigh >= highPort-1) {
		return false
	}
	return p >= ephemeralLow && p <= ephemeralHigh
}

// ephemeralRange reads the Linux ephemeral port range; 0, 0 elsewhere.
func ephemeralRange() (int, int) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0
	}
	var lo, hi int
	if _, err := fmt.Sscan(string(b), &lo, &hi); err != nil || lo <= 0 || hi < lo {
		return 0, 0
	}
	return lo, hi
}

// freeUDP reports whether nothing is bound to UDP port p.
func freeUDP(p int) bool {
	for _, a := range addrs(p) {
		c, err := net.ListenPacket("udp"+a.v, a.addr)
		if err != nil {
			if a.v == "6" && noIPv6(err) {
				continue
			}
			return false
		}
		_ = c.Close()
	}
	return true
}

// freeTCP reports whether nothing listens on TCP port p.
func freeTCP(p int) bool {
	for _, a := range addrs(p) {
		l, err := net.Listen("tcp"+a.v, a.addr)
		if err != nil {
			if a.v == "6" && noIPv6(err) {
				continue
			}
			return false
		}
		_ = l.Close()
	}
	return true
}

type addr struct{ v, addr string }

// addrs are the addresses a port must be free on: the IPv4 loopback and
// wildcard, and the IPv6 wildcard, which a dual-stack socket (":port", what
// the PubSub UDP transport and Docker bind) occupies as well.
func addrs(p int) []addr {
	return []addr{
		{"4", fmt.Sprintf("127.0.0.1:%d", p)},
		{"4", fmt.Sprintf("0.0.0.0:%d", p)},
		{"6", fmt.Sprintf("[::]:%d", p)},
	}
}

// InUse reports whether err is a bind error because the address is in use
// (EADDRINUSE, WSAEADDRINUSE on Windows).
func InUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || (err != nil && strings.Contains(err.Error(), "Only one usage of each socket address"))
}

// noIPv6 reports whether err means the host has no IPv6, as opposed to the
// port being taken.
func noIPv6(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT)
}
