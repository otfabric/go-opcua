// SPDX-License-Identifier: MIT

package mdns

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

// The work for a query is bounded by the services and not by how often they are
// asked for.
func TestQueryRepeatedQuestions(t *testing.T) {
	b := newBench(t)
	for i := range 200 {
		require.NoError(t, b.n.Register(Service{Instance: fmt.Sprintf("s%d", i), Type: opcType, Host: "h.local.", Port: 4840,
			Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}))
	}
	b.n.mu.Lock()
	defer b.n.mu.Unlock()
	query := func(qs ...Question) float64 {
		return testing.AllocsPerRun(5, func() {
			b.n.out = nil
			b.n.handleQuery(b.now, -1, &Message{Questions: qs}, netip.MustParseAddrPort("192.0.2.9:5353"))
		})
	}
	one := query(Question{Name: typeFQDN(opcType), Type: TypePTR, Class: ClassIN})
	require.NotEmpty(t, b.n.out)
	var many, other, types []Question
	for i := range 1500 {
		many = append(many, Question{Name: typeFQDN(opcType), Type: TypePTR, Class: ClassIN})
		other = append(other, Question{Name: fmt.Sprintf("n%d.local.", i), Type: TypePTR, Class: ClassIN})
		types = append(types, Question{Name: typeFQDN(opcType), Type: uint16(1000 + i), Class: ClassIN})
	}
	require.Less(t, query(many...), 2*one+10*1500)
	require.Less(t, query(other...), 2*one+10*1500)
	require.Empty(t, b.n.out)
	require.Less(t, query(types...), 2*one+10*1500)
	require.Empty(t, b.n.out)

	// The known answers are compared by key.
	var held []Record
	for i := range 2 * maxHeld {
		held = append(held, Record{Name: "s1." + typeFQDN(opcType), Type: TypeSRV, Class: ClassIN, TTL: 120, SRV: &SRV{Port: uint16(i), Target: "h.local."}})
	}
	b.n.out = nil
	b.n.handleQuery(b.now, -1, &Message{Questions: []Question{{Name: "s1." + typeFQDN(opcType), Type: TypeSRV, Class: ClassIN}}, Answers: held}, netip.MustParseAddrPort("192.0.2.9:5353"))
	require.Len(t, b.n.out, 1, "none of them is the record")
}
