// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/internal/cmd/interopresult/ledger"
)

// The counts of docs/FEATURE-STATUS.md are between these lines.
const (
	statusBegin = "<!-- Counts of the interop ledgers: written by go generate ./interop, do not edit. -->\n"
	statusEnd   = "<!-- End of the counts of the interop ledgers. -->\n"
)

// profileTitles are the profiles of capabilities.json that are not their own
// title.
var profileTitles = map[string]string{
	"alarms-conditions":      "Alarms and conditions",
	"attribute":              "Attribute services",
	"certificate-management": "Certificate management (GDS)",
	"pubsub":                 "PubSub",
}

func profileTitle(p string) string {
	if t := profileTitles[p]; t != "" {
		return t
	}
	return strings.ToUpper(p[:1]) + strings.ReplaceAll(p[1:], "-", " ")
}

// statusTables renders the capabilities per area as the ledger of open62541 and
// Milo has them (the first one), and the rows of every ledger per status.
func statusTables(caps []capability, ledgers []*ledger.Ledger) string {
	client, server := map[string]bool{}, map[string]bool{}
	for _, e := range ledgers[0].Entries {
		if e.Status != ledger.Verified {
			continue
		}
		if strings.HasPrefix(e.Direction, "go-client-to-") {
			client[e.Capability] = true
		} else {
			server[e.Capability] = true
		}
	}
	type counts struct{ all, client, server, none int }
	var order []string
	areas := map[string]*counts{}
	total := &counts{}
	for _, c := range caps {
		title := profileTitle(c.Profile)
		if areas[title] == nil {
			areas[title] = &counts{}
			order = append(order, title)
		}
		for _, n := range []*counts{areas[title], total} {
			n.all++
			if client[c.ID] {
				n.client++
			}
			if server[c.ID] {
				n.server++
			}
			if !client[c.ID] && !server[c.ID] {
				n.none++
			}
		}
	}
	slices.Sort(order)

	var b strings.Builder
	fmt.Fprintf(&b, "Ledgers of opcua-interop %s.\n\n", interopVersionPin)
	b.WriteString("| Area | Capabilities | Client verified | Server verified | Not verified |\n|---|---:|---:|---:|---:|\n")
	for _, title := range order {
		n := areas[title]
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", title, n.all, n.client, n.server, n.none)
	}
	fmt.Fprintf(&b, "| **Total** | **%d** | **%d** | **%d** | **%d** |\n\n", total.all, total.client, total.server, total.none)

	b.WriteString("Rows (a capability in one direction) of each ledger:\n\n")
	b.WriteString("| Ledger | Rows | Verified | Unverified | Unsupported | Deferred | Not applicable | Blocked |\n|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, l := range ledgers {
		n := map[string]int{}
		for _, e := range l.Entries {
			n[string(e.Status)]++
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", ledgerName(l), len(l.Entries),
			n["verified"], n["unverified"], n["unsupported"], n["deferred"], n["not-applicable"], n["blocked"])
	}
	return b.String()
}

// replaceStatus puts tables between the markers of doc.
func replaceStatus(doc, tables string) (string, error) {
	before, rest, ok := strings.Cut(doc, statusBegin)
	if !ok {
		return "", errors.New("the document has no line " + strings.TrimSpace(statusBegin))
	}
	_, after, ok := strings.Cut(rest, statusEnd)
	if !ok {
		return "", errors.New("the document has no line " + strings.TrimSpace(statusEnd))
	}
	return before + statusBegin + "\n" + tables + "\n" + statusEnd + after, nil
}
