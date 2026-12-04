// SPDX-License-Identifier: MIT

package callback

import (
	"testing"
	"time"
)

func TestCategoryAndKindNames(t *testing.T) {
	for c, want := range map[Category]string{
		Authorization: "authorization", Data: "data", Persistence: "persistence", Transport: "transport", numCategories: "unknown",
	} {
		if got := c.String(); got != want {
			t.Errorf("Category(%d).String() = %q, want %q", c, got, want)
		}
	}
	for k, want := range map[Kind]string{
		Done: "done", Panicked: "panicked", Exited: "exited", TimedOut: "timed out",
		Cancelled: "cancelled", Rejected: "rejected", Closed: "closed", Closed + 1: "unknown",
	} {
		if got := k.String(); got != want {
			t.Errorf("Kind(%d).String() = %q, want %q", k, got, want)
		}
	}
}

func TestOutcomeUncertain(t *testing.T) {
	for k, want := range map[Kind]bool{
		Done: false, Panicked: true, Exited: true, TimedOut: true, Cancelled: true, Rejected: false, Closed: false,
	} {
		if got := (Outcome{Kind: k}).Uncertain(); got != want {
			t.Errorf("Outcome{%v}.Uncertain() = %v, want %v", k, got, want)
		}
	}
}

func TestDefaultBudgets(t *testing.T) {
	b := DefaultBudgets()
	want := map[Category]Budget{
		Authorization: {Workers: 16, PerResource: 8, PerSession: 4, Limit: 5 * time.Second},
		Data:          {Workers: 64, PerResource: 16, PerSession: 8, Limit: 60 * time.Second},
		Persistence:   {Workers: 4, PerResource: 1, Limit: 30 * time.Second},
		Transport:     {Workers: 64, PerResource: 4, PerSession: 4, Limit: 30 * time.Second},
	}
	if len(b) != len(want) {
		t.Fatalf("DefaultBudgets has %d categories, want %d", len(b), len(want))
	}
	for c, w := range want {
		if b[c] != w {
			t.Errorf("DefaultBudgets()[%v] = %+v, want %+v", c, b[c], w)
		}
	}
}

type countKick struct{ n *int }

func (k countKick) kick() { *k.n++ }

func TestAccountOutOfRange(t *testing.T) {
	a := NewAccount(map[Category]Budget{numCategories: {Workers: 1}, Data: {Workers: 1}})
	if (a.Stats(numCategories) != Stats{}) || (a.Budget(numCategories) != Budget{}) {
		t.Fatal("an unknown category has counters or a budget")
	}
	if a.reserve(numCategories, "r", "", nil) {
		t.Fatal("an unknown category admitted")
	}
	if a.Budget(Data).Workers != 1 || a.Budget(Authorization).Workers != 0 {
		t.Fatalf("budgets = %+v, %+v", a.Budget(Data), a.Budget(Authorization))
	}
	// A category without a budget admits nothing.
	if a.reserve(Authorization, "r", "", nil) {
		t.Fatal("a category without workers admitted")
	}
}

// TestAccountReservations checks the three admission keys and that release
// returns the counters, and the maps, to their state before.
func TestAccountReservations(t *testing.T) {
	a := NewAccount(map[Category]Budget{Data: {Workers: 3, PerResource: 2, PerSession: 1}})
	if !a.reserve(Data, "h", "s1", nil) {
		t.Fatal("first reservation refused")
	}
	if a.reserve(Data, "h", "s1", nil) {
		t.Fatal("second reservation of session s1 admitted (PerSession 1)")
	}
	if !a.reserve(Data, "h", "s2", nil) {
		t.Fatal("reservation of session s2 refused")
	}
	if a.reserve(Data, "h", "s3", nil) {
		t.Fatal("third reservation of resource h admitted (PerResource 2)")
	}
	if !a.reserve(Data, "v", "", nil) {
		t.Fatal("reservation of resource v without session refused")
	}
	if a.reserve(Data, "w", "", nil) {
		t.Fatal("fourth reservation admitted (Workers 3)")
	}
	st := a.Stats(Data)
	if st.Reserved != 3 || st.Admitted != 3 || st.Rejected != 3 {
		t.Fatalf("stats = %+v", st)
	}
	parked := 0
	if a.reserve(Data, "w", "", countKick{&parked}) {
		t.Fatal("admitted while full")
	}
	a.park(Data, countKick{&parked})
	for _, k := range a.release(Data, "h", "s1", false, Done) {
		k.kick()
	}
	if parked != 2 {
		t.Fatalf("parked kicks = %d, want 2", parked)
	}
	if kicks := a.release(Data, "h", "s2", false, Panicked); len(kicks) != 0 {
		t.Fatalf("a kick ran twice: %d", len(kicks))
	}
	a.abandon(Data, true)
	a.release(Data, "v", "", true, Exited)
	st = a.Stats(Data)
	if st.Reserved != 0 || st.Abandoned != 0 || st.Completed != 1 || st.Panicked != 1 || st.Exited != 1 || st.TimedOut != 1 {
		t.Fatalf("stats after release = %+v", st)
	}
	if len(a.cats[Data].byResource) != 0 || len(a.cats[Data].bySession) != 0 {
		t.Fatalf("maps not emptied: %v %v", a.cats[Data].byResource, a.cats[Data].bySession)
	}
	a.abandon(Data, false)
	if a.Stats(Data).Cancelled != 1 {
		t.Fatal("cancellation not counted")
	}
	// PerResource zero means Workers.
	b := NewAccount(map[Category]Budget{Data: {Workers: 2}})
	for i := range 2 {
		if !b.reserve(Data, "h", "", nil) {
			t.Fatalf("reservation %d of one resource refused: PerResource 0 did not mean Workers", i)
		}
	}
	b.release(Data, "h", "", false, Cancelled)
	if b.Stats(Data).Skipped != 1 {
		t.Fatal("skipped execution not counted")
	}
	if g1, g2 := a.generation(), a.generation(); g1 != 1 || g2 != 2 {
		t.Fatalf("generations %d, %d", g1, g2)
	}
}
