// SPDX-License-Identifier: MIT

// Command interopshard deals the interop tests out to CI shards of about
// equal running time, by their recorded durations.
//
//	go test -tags=interop -list '.*' ./interop/ | go run ./internal/cmd/interopshard -shard 3 -shards 16
//
// prints the -run pattern of shard 3: the tests, longest first, each given to
// the shard with the least time so far. A test without a recorded duration
// counts as the median of the recorded ones, so a new test is still run,
// in exactly one shard. Refresh the durations from the `go test -v` output of
// a run of the whole suite (CI shard logs, concatenated):
//
//	go run ./internal/cmd/interopshard -record < shards.log > interop/durations.txt
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func main() {
	var (
		shard     = flag.Int("shard", 0, "shard to print, 1-based")
		shards    = flag.Int("shards", 0, "number of shards")
		durations = flag.String("durations", "interop/durations.txt", "recorded test durations")
		record    = flag.Bool("record", false, "write the durations of the go test -v output on stdin")
	)
	flag.Parse()
	var err error
	if *record {
		err = recordDurations(os.Stdin, os.Stdout)
	} else {
		err = printShard(os.Stdin, os.Stdout, *durations, *shard, *shards)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "interopshard:", err)
		os.Exit(1)
	}
}

func printShard(list io.Reader, w io.Writer, durationsPath string, shard, shards int) error {
	if shards < 1 || shard < 1 || shard > shards {
		return fmt.Errorf("shard %d of %d", shard, shards)
	}
	f, err := os.Open(durationsPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	known, err := readDurations(f)
	if err != nil {
		return err
	}
	tests, err := readTests(list)
	if err != nil {
		return err
	}
	got := assign(tests, known, shards)[shard-1]
	_, err = fmt.Fprintln(w, strings.Join(got, "|"))
	return err
}

// readTests returns the test names of `go test -list` output.
func readTests(r io.Reader) ([]string, error) {
	var tests []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); strings.HasPrefix(t, "Test") {
			tests = append(tests, t)
		}
	}
	return tests, sc.Err()
}

// readDurations reads lines of "TestName seconds".
func readDurations(r io.Reader) (map[string]float64, error) {
	d := map[string]float64{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("durations:%d: malformed line %q", n, line)
		}
		s, err := strconv.ParseFloat(f[1], 64)
		if err != nil || s < 0 {
			return nil, fmt.Errorf("durations:%d: malformed line %q", n, line)
		}
		d[f[0]] = s
	}
	return d, sc.Err()
}

// assign deals the tests out to n shards, longest first, each to the shard
// with the least time so far (ties: the lower shard; equal durations: by
// name). Every test is in exactly one shard, and the result depends only on
// its inputs, so every shard job computes the same split.
func assign(tests []string, known map[string]float64, n int) [][]string {
	est := median(known)
	type item struct {
		name string
		d    float64
	}
	items := make([]item, 0, len(tests))
	seen := map[string]bool{}
	for _, t := range tests {
		if seen[t] {
			continue
		}
		seen[t] = true
		d, ok := known[t]
		if !ok {
			d = est
		}
		items = append(items, item{t, d})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].d != items[j].d {
			return items[i].d > items[j].d
		}
		return items[i].name < items[j].name
	})
	out := make([][]string, n)
	load := make([]float64, n)
	for _, it := range items {
		m := 0
		for i := 1; i < n; i++ {
			if load[i] < load[m] {
				m = i
			}
		}
		load[m] += it.d
		out[m] = append(out[m], it.name)
	}
	for _, s := range out {
		sort.Strings(s)
	}
	return out
}

func median(d map[string]float64) float64 {
	if len(d) == 0 {
		return 1
	}
	v := make([]float64, 0, len(d))
	for _, s := range d {
		v = append(v, s)
	}
	sort.Float64s(v)
	return v[len(v)/2]
}

var resultLine = regexp.MustCompile(`--- (?:PASS|FAIL|SKIP): (Test\w+) \(([0-9.]+)s\)`)

// recordDurations writes the durations of the top-level tests in go test -v
// output, sorted by name; a test seen more than once keeps its longest run.
func recordDurations(r io.Reader, w io.Writer) error {
	d := map[string]float64{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		m := resultLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		s, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			continue
		}
		if old, ok := d[m[1]]; !ok || s > old {
			d[m[1]] = s
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(d) == 0 {
		return errors.New("no test results in the input")
	}
	names := make([]string, 0, len(d))
	for n := range d {
		names = append(names, n)
	}
	sort.Strings(names)
	bw := bufio.NewWriter(w)
	_, _ = fmt.Fprintln(bw, "# Durations of the interop tests in seconds, from the go test -v output of")
	_, _ = fmt.Fprintln(bw, "# a CI run (go run ./internal/cmd/interopshard -record). They only balance")
	_, _ = fmt.Fprintln(bw, "# the shards: a missing or stale entry never leaves a test out.")
	for _, n := range names {
		_, _ = fmt.Fprintf(bw, "%s %.2f\n", n, d[n])
	}
	return bw.Flush()
}
