// SPDX-License-Identifier: MIT

// Package callback is the bounded execution foundation for application code
// that the library calls (callback-isolation workstream 3a, design
// docs/design/callback-isolation.md §5). It gives guarantees, not a
// framework: a component uses it only where application code would
// otherwise run on a shared essential worker, under a lock, or without a
// bound (§0 of the design).
//
// The guarantees:
//
//   - Bounded admission that never waits. Each execution takes its own
//     reservation of its Category, of its resource within the category and
//     of its session. When one is not free, the execution is refused at once
//     with ErrRejected. Nothing queues without bound, and a reentrant call
//     can never wait for capacity that its own caller holds.
//   - Reservations last until the application code terminates, not until
//     its caller stops waiting. A callback that ignores cancellation keeps
//     its reservation, and no replacement goroutine is started for it, so
//     the goroutines that run application code never exceed the budgets.
//   - No ownership is inferred from a context, and no goroutine identity is
//     used. A context carries cancellation and a deadline, nothing else.
//   - Workers are created lazily: an Executor that runs nothing starts no
//     goroutine, and arms no timer before Close.
//   - A panic is recovered and a runtime.Goexit is detected; the worker is
//     replaced once. Neither is reported through application code on the
//     failed worker: reports go through a Lane of their own.
//   - Shutdown is a bounded state transition. Close starts the shutdown at
//     once, without blocking, and then waits for running executions for at
//     most the earlier of its context's deadline and the library-owned
//     shutdown bound, measured on the monotonic clock, also when the caller
//     passes context.Background(). A callback that calls Close, directly or
//     through other calls, therefore waits at most that bound.
//   - Accounting outlives generations. Budgets and reservations belong to an
//     Account owned by the long-lived owner (a server, a client, a PubSub);
//     an Executor is one generation of it. An execution abandoned by a closed
//     Executor keeps its reservation in the Account until it terminates, so
//     a new Executor on the same Account starts with it.
//   - A shared loop never waits on application code. A Stage is the bounded,
//     ordered queue of one consumer, served by the Executor: the loop
//     appends and continues, and a blocked callback stalls only that
//     consumer's Stage.
//
// A Lane is the observational counterpart: a bounded queue (items and
// bytes) and one goroutine for one observer, never waited for, that drops
// and counts when full and never reports its own failures through the
// observer.
package callback
