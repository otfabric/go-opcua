// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/internal/cmd/interopresult/ledger"
)

func TestStatusTables(t *testing.T) {
	caps := []capability{{ID: "view.a", Profile: "view"}, {ID: "attr.a", Profile: "attribute"}, {ID: "attr.b", Profile: "attribute"}}
	first := &ledger.Ledger{Entries: []*ledger.Row{
		{Capability: "attr.a", Direction: "go-client-to-milo-server", Status: "verified"},
		{Capability: "attr.a", Direction: "milo-client-to-go-server", Status: "verified"},
		{Capability: "attr.b", Direction: "milo-client-to-go-server", Status: "verified"},
		{Capability: "view.a", Direction: "go-client-to-milo-server", Status: "deferred"},
	}}
	got := statusTables(caps, []*ledger.Ledger{first})
	for _, want := range []string{
		"| Attribute services | 2 | 1 | 2 | 0 |\n| View | 1 | 0 | 0 | 1 |\n| **Total** | **3** | **1** | **2** | **1** |\n",
		" | 4 | 3 | 0 | 0 | 1 | 0 | 0 |\n",
		interopVersionPin,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

func TestReplaceStatus(t *testing.T) {
	doc := "before\n" + statusBegin + "old\n" + statusEnd + "after\n"
	got, err := replaceStatus(doc, "new\n")
	if want := "before\n" + statusBegin + "\nnew\n\n" + statusEnd + "after\n"; err != nil || got != want {
		t.Errorf("replaceStatus: %q, %v; want %q", got, err, want)
	}
	if again, err := replaceStatus(got, "new\n"); err != nil || again != got {
		t.Errorf("a second time: %q, %v; want no change", again, err)
	}
	for _, bad := range []string{"none", statusBegin + "no end"} {
		if _, err := replaceStatus(bad, "new"); err == nil {
			t.Errorf("replaceStatus(%q) succeeded", bad)
		}
	}
}
