// SPDX-License-Identifier: MIT

package ua_test

import (
	"errors"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua/ua"
)

// A NodeId as it is written in a configuration file, checked when it is read.
func ExampleParseNodeID() {
	for _, s := range []string{"i=2258", "ns=2;s=Boiler.Temperature", "ns=2;i=abc"} {
		n, err := ua.ParseNodeID(s)
		if err != nil {
			fmt.Println("invalid:", s)
			continue
		}
		fmt.Println(n.Namespace(), n)
	}
	// Output:
	// 0 i=2258
	// 2 ns=2;s=Boiler.Temperature
	// invalid: ns=2;i=abc
}

// A Variant holds one value, an array or a matrix, and knows its DataType.
func ExampleNewVariant() {
	for _, v := range []any{21.5, []string{"a", "b"}, [][]int32{{1, 2}, {3, 4}}} {
		x, err := ua.NewVariant(v)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(x.Type(), x.ArrayLength(), x.ArrayDimensions(), x.Value())
	}
	// Output:
	// TypeIDDouble 0 [] 21.5
	// TypeIDString 2 [] [a b]
	// TypeIDInt32 4 [2 2] [[1 2] [3 4]]
}

// A StatusCode is an error, which errors.Is finds in the error of a service.
func ExampleStatusCode() {
	err := fmt.Errorf("read the boiler: %w", ua.StatusBadNodeIDUnknown)
	fmt.Println(errors.Is(err, ua.StatusBadNodeIDUnknown))
	// Output: true
}
