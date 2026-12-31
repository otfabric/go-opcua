// SPDX-License-Identifier: MIT

//go:build unix

// Command datachange measures what a server spends on cyclically changing
// variables: every variable changes at each tick, and every client monitors
// all of them. The server runs in a process of its own, the clients in
// another; see ../README.md.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// load is the workload, which the command hands to the server and the client
// process as flags.
type load struct {
	impl     string
	objects  int
	clients  int
	tick     time.Duration
	warmup   time.Duration
	duration time.Duration
	secure   bool
	numeric  bool
	dir      string
	cpu      string
	allocs   string
}

// perObject is how many variables an object has: 26 Double, an Int32 and a
// String.
const perObject = 28

func (l *load) flags(fs *flag.FlagSet) {
	fs.StringVar(&l.impl, "impl", "both", "server: go-opcua, awcullen or both")
	fs.IntVar(&l.objects, "objects", 540, "objects of 28 variables each")
	fs.IntVar(&l.clients, "clients", 3, "clients, each of which monitors every variable")
	fs.DurationVar(&l.tick, "tick", time.Second, "time between two changes of a variable, and the sampling and publishing interval")
	fs.DurationVar(&l.warmup, "warmup", 5*time.Second, "time between the subscriptions and the measurement")
	fs.DurationVar(&l.duration, "duration", 20*time.Second, "time of the measurement")
	fs.BoolVar(&l.secure, "secure", false, "Basic256Sha256 with SignAndEncrypt instead of no security")
	fs.BoolVar(&l.numeric, "numeric", false, "numeric NodeIds instead of strings")
	fs.StringVar(&l.dir, "dir", "", "directory of the certificates (default: a temporary one)")
	fs.StringVar(&l.cpu, "cpuprofile", "", "write a CPU profile of the server to this file")
	fs.StringVar(&l.allocs, "allocprofile", "", "write a profile of the allocations of the server to this file")
}

func (l *load) args() []string {
	return []string{
		"-impl", l.impl, "-dir", l.dir, "-objects", fmt.Sprint(l.objects), "-clients", fmt.Sprint(l.clients),
		"-tick", l.tick.String(), fmt.Sprintf("-secure=%t", l.secure), fmt.Sprintf("-numeric=%t", l.numeric),
	}
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("datachange: ")
	role, args := "run", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		role, args = args[0], args[1:]
	}
	var l load
	fs := flag.NewFlagSet(role, flag.ExitOnError)
	l.flags(fs)
	url := fs.String("url", "", "endpoint of the server (for the client process)")
	repeat := fs.Int("repeat", 1, "how often to measure; with -impl both the servers take turns")
	_ = fs.Parse(args)

	var err error
	switch role {
	case "run":
		err = run(l, *repeat)
	case "server":
		err = serve(l)
	case "client":
		err = consume(l, *url)
	default:
		err = fmt.Errorf("unknown command %q", role)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// sample is what a process reports of itself when it is asked.
type sample struct {
	// CPU is the user and system time so far.
	CPU time.Duration
	// Changes are the data changes that each client got so far.
	Changes []int64 `json:",omitempty"`
}

func run(l load, repeat int) error {
	if l.dir == "" {
		dir, err := os.MkdirTemp("", "datachange")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		l.dir = dir
	}
	if err := makePKI(l.dir); err != nil {
		return err
	}
	impls := []string{l.impl}
	if l.impl == "both" {
		impls = []string{"go-opcua", "awcullen"}
	}
	security := "None"
	if l.secure {
		security = "Basic256Sha256 SignAndEncrypt"
	}
	fmt.Printf("%d variables, tick %s, %d clients, %s, measured for %s\n\n", l.objects*perObject, l.tick, l.clients, security, l.duration)
	fmt.Println("| Server | CPU (100 % = one core) | RSS | Data changes/s per client | Expected |")
	fmt.Println("|---|---|---|---|---|")
	for range repeat {
		for _, impl := range impls {
			l.impl = impl
			if err := measure(l); err != nil {
				return fmt.Errorf("%s: %w", impl, err)
			}
		}
	}
	return nil
}

func measure(l load) error {
	srv, url, err := start("server", l.args()...)
	if err != nil {
		return err
	}
	defer srv.stop()
	clients, _, err := start("client", append(l.args(), "-url", url)...)
	if err != nil {
		return err
	}
	defer clients.stop()

	time.Sleep(l.warmup)
	if l.cpu != "" {
		if err := srv.tell("cpuprofile " + profileOf(l.cpu, l.impl)); err != nil {
			return err
		}
	}
	s0, err := srv.sample()
	if err != nil {
		return err
	}
	c0, err := clients.sample()
	if err != nil {
		return err
	}
	begin := time.Now()
	time.Sleep(l.duration)
	c1, err := clients.sample()
	if err != nil {
		return err
	}
	s1, err := srv.sample()
	if err != nil {
		return err
	}
	took := time.Since(begin)
	rss, err := rssOf(srv.cmd.Process.Pid)
	if err != nil {
		return err
	}
	if l.cpu != "" {
		if err := srv.tell("cpuprofile"); err != nil {
			return err
		}
	}
	if l.allocs != "" {
		if err := srv.tell("allocprofile " + profileOf(l.allocs, l.impl)); err != nil {
			return err
		}
	}
	rates := make([]string, len(c1.Changes))
	for i := range rates {
		rates[i] = fmt.Sprintf("%.0f", float64(c1.Changes[i]-c0.Changes[i])/took.Seconds())
	}
	fmt.Printf("| %s | %.1f %% | %d MB | %s | %.0f |\n", l.impl, 100*(s1.CPU-s0.CPU).Seconds()/took.Seconds(), rss>>20,
		strings.Join(rates, ", "), float64(l.objects*perObject)/l.tick.Seconds())
	return nil
}

// profileOf is the file of the profile of impl: name with impl before its
// extension.
func profileOf(name, impl string) string {
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		return name[:i] + "-" + impl + name[i:]
	}
	return name + "-" + impl
}

// process is a server or client process, which answers a line on its standard
// input with one on its standard output.
type process struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// start runs this program in the given role and returns the process and its
// first line, which it writes when it is ready.
func start(role string, args ...string) (*process, string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	p := &process{cmd: exec.Command(self, append([]string{role}, args...)...)}
	p.cmd.Stderr = os.Stderr
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		return nil, "", err
	}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	p.out = bufio.NewReader(out)
	if err := p.cmd.Start(); err != nil {
		return nil, "", err
	}
	line, err := p.out.ReadString('\n')
	if err != nil {
		p.stop()
		return nil, "", fmt.Errorf("the %s did not start: %w", role, err)
	}
	return p, strings.TrimSpace(line), nil
}

func (p *process) ask(line string) (string, error) {
	if _, err := fmt.Fprintln(p.in, line); err != nil {
		return "", err
	}
	answer, err := p.out.ReadString('\n')
	return strings.TrimSpace(answer), err
}

func (p *process) tell(line string) error {
	answer, err := p.ask(line)
	if err == nil && answer != "ok" {
		err = errors.New(answer)
	}
	return err
}

func (p *process) sample() (s sample, err error) {
	answer, err := p.ask("sample")
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal([]byte(answer), &s)
}

// stop ends the process: it exits when its standard input is closed.
func (p *process) stop() {
	_ = p.in.Close()
	done := make(chan struct{})
	go func() {
		_ = p.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
	}
}
