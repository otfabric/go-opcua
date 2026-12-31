// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"fmt"
	"net"
	"strconv"
	"time"
)

// serve runs the server and changes its variables.
func serve(l load) error {
	port, err := freePort()
	if err != nil {
		return err
	}
	var set func(i int, value any, now time.Time)
	switch l.impl {
	case "go-opcua":
		set, err = serveGoOPCUA(l, port)
	case "awcullen":
		set, err = serveAwcullen(l, port)
	default:
		err = fmt.Errorf("unknown server %q", l.impl)
	}
	if err != nil {
		return err
	}
	go func() {
		tick := 0
		for now := range time.Tick(l.tick) {
			tick++
			for i := range l.objects * perObject {
				set(i, valueAt(i, tick), now)
			}
		}
	}()
	return answer("opc.tcp://localhost:"+strconv.Itoa(port), nil)
}

// valueAt is the value of the i-th variable at a tick: another one than at the
// tick before.
func valueAt(i, tick int) any {
	switch i % perObject {
	case perObject - 1:
		return "state " + strconv.Itoa(tick)
	case perObject - 2:
		return int32(tick)
	default:
		return float64(tick) + float64(i)/1000
	}
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
