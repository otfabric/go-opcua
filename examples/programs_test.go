// SPDX-License-Identifier: MIT

package examples

import (
	"bytes"
	"context"
	"flag"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// notRun are the programs that TestPrograms does not run, and why.
var notRun = map[string]string{
	"quickstart/client": "has a test of its own",
	"quickstart/server": "has a test of its own",
	"uafx/cm":           "has a test of its own",
	"uafx/inspect":      "has a test of its own",
	"uafx/server":       "has a test of its own",
	"crypto":            "deprecated: examples/security is run",
	"server":            "deprecated: speaks no OPC UA",
	"server_test":       "deprecated: examples/quickstart/server is tested",
}

// limit is how long a program may take to print what is expected.
const limit = 40 * time.Second

// udt is the structure that examples/udt registers.
type udt struct {
	AlarmAck, AlarmBlock int32
	E1, Man              bool
	ManOut               float32
}

// TestPrograms builds every example program and runs it, with the certificates of
// examples/pki: the servers, and the clients against them. A client has to end
// without an error, and each program to print what its documentation promises.
func TestPrograms(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs all programs")
	}
	bin, work := build(t), t.TempDir()
	covered := map[string]bool{}
	run := func(t *testing.T, name, want string, args ...string) {
		t.Helper()
		start(t, bin, work, name, args...).ends(want)
	}

	run(t, "pki", "server-key.pem")
	covered["pki"] = true

	servers := map[string]string{"plant": plant(t, work)}
	for _, name := range []string{"server/node_server", "server/map_server", "server/method_server", "server/NodeSet2_server", "pubsub/server"} {
		covered[name] = true
		args := []string{"-port", "0"}
		want := `listening on \[(\S+)\]`
		if name == "pubsub/server" {
			args, want = append(args, "-pubsub", "opc.udp://127.0.0.1:0"), `OPC UA server on port (\d+)`
		}
		p := start(t, bin, work, name, args...)
		m := p.prints(want)
		if m == nil {
			t.FailNow()
		}
		servers[name] = m[1]
	}

	const node2 = "ns=1;s=TestVar2"
	clients := []struct {
		prog, server, want string
		args               []string
		// stays: the program runs until it is interrupted.
		stays bool
	}{
		{prog: "accesslevel", server: "server/node_server", want: `UserAccessLevel: \S+`, args: []string{"-node", node2}},
		{prog: "browse", server: "server/node_server", want: `TestVar2`, args: []string{"-node", "i=85", "-depth", "2"}},
		{prog: "datetime", server: "server/map_server", want: `20\d\d-\d\d-\d\d`},
		{prog: "discovery", server: "plant", want: `ApplicationURI: urn:`},
		{prog: "endpoints", server: "server/node_server", want: `Basic256Sha256 MessageSecurityModeSignAndEncrypt`},
		{prog: "history-read", server: "plant", want: `21\.5`, args: []string{"-node", "ns=1;s=History"}},
		{prog: "history-read-simple", server: "plant", want: `read 3 historical value\(s\)`, args: []string{"-node", "ns=1;s=History"}},
		{prog: "history-read-simple", server: "plant", want: `pump started`, args: []string{"-node", "ns=1;s=Pump", "-events", "-limit", "1"}},
		{prog: "method", server: "server/method_server", want: `(?s)CallMethod: square\(12\) = 144.*Call: square\(12\) = 144`},
		{prog: "metrics", server: "server/node_server", want: `value: 20\d\d-`},
		{prog: "monitor", server: "plant", want: `(?s)\[callback\].*\[channel \]|\[channel \].*\[callback\]`, args: []string{"-node", "i=2258", "-interval", "50ms"}, stays: true},
		{prog: "node-summary", server: "server/node_server", want: `BrowseName: +TestVar2`, args: []string{"-node", node2}},
		{prog: "read", server: "server/node_server", want: `ReadValue: \d+`, args: []string{"-node", node2, "-node2", "i=2258"}},
		{prog: "readmulti", server: "server/node_server", want: `s=TestVar2 = \d+`, args: []string{"-depth", "2"}},
		{prog: "reconnect", server: "plant", want: `(?s)\[STATE\] Connected.*\[READ\] ns=0;i=2258 = 20`, stays: true},
		{prog: "regread", server: "server/node_server", want: `(?m)^\d+$`, args: []string{"-node", node2}},
		{prog: "security", server: "server/node_server", want: `Aes256_Sha256_RsaPss +SignAndEncrypt`, args: []string{"-list"}},
		{prog: "security", server: "server/node_server", want: `Server time: 20`},
		{prog: "serverstatus", server: "server/NodeSet2_server", want: `(?s)State: .*Running.*UA/DI/`},
		{prog: "subscribe", server: "server/node_server", want: `MonitoredItem with client handle \d+ = \d+`, args: []string{"-node", node2, "-interval", "50ms"}, stays: true},
		{prog: "subscribe", server: "plant", want: `pump started`, args: []string{"-node", "i=2253", "-event", "-interval", "50ms"}, stays: true},
		{prog: "translate", server: "server/node_server", want: `NodeFromPath\("Server\.ServerStatus"\) = i=2256`},
		{prog: "trigger", server: "plant", want: `MonitoredItem with client handle`, args: []string{"-trigger", "i=2258", "-report", "ns=1;s=Text", "-interval", "50ms"}, stays: true},
		{prog: "udt", server: "plant", want: `AlarmAck:7.*ManOut:1\.5`, args: []string{"-node", "ns=1;s=Structure"}},
		{prog: "write", server: "plant", want: `(?m)WriteNodeValue status: .*Good`, args: []string{"-node", "ns=1;s=Text", "-value", "written"}},
	}
	for _, c := range clients {
		covered[c.prog] = true
	}
	for _, name := range []string{"gds-pull", "pubsub/publisher", "pubsub/subscriber"} {
		covered[name] = true
	}
	for _, name := range programs(t) {
		if !covered[name] && notRun[name] == "" {
			t.Errorf("examples/%s is not run: add it to the table", name)
		}
	}

	t.Run("clients", func(t *testing.T) {
		for _, c := range clients {
			t.Run(c.prog, func(t *testing.T) {
				t.Parallel()
				url := servers[c.server]
				p := start(t, bin, work, c.prog, append(c.args, "-endpoint", url)...)
				if c.stays {
					p.prints(c.want)
				} else {
					p.ends(c.want)
				}
			})
		}
		t.Run("gds-pull", func(t *testing.T) {
			t.Parallel()
			run(t, "gds-pull", "the enrolled client is connected to the enrolled server")
		})
		t.Run("pubsub", func(t *testing.T) {
			t.Parallel()
			const url = "opc.udp://127.0.0.1:14843"
			sub := start(t, bin, work, "pubsub/subscriber", "-url", url)
			sub.prints("listening on")
			start(t, bin, work, "pubsub/publisher", "-url", url).prints("publishing to")
			sub.prints(`#\d+ from`)
		})
	})
}

// programs returns the directories of the main packages.
func programs(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if dir := filepath.ToSlash(filepath.Dir(path)); bytes.Contains(b, []byte("\nfunc main()")) && !slices.Contains(out, dir) {
			out = append(out, dir)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// build builds the programs that are run and returns the directory they are in.
func build(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(2, runtime.NumCPU()/2))
	for _, name := range programs(t) {
		if notRun[name] != "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if b, err := exec.Command("go", "build", "-o", executable(dir, name), "./"+name).CombinedOutput(); err != nil {
				t.Errorf("go build ./examples/%s: %v\n%s", name, err, b)
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	return dir
}

func executable(dir, name string) string {
	file := filepath.Join(dir, strings.ReplaceAll(name, "/", "-"))
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	return file
}

// program is a running program.
type program struct {
	t    *testing.T
	name string
	done chan error

	mu     sync.Mutex
	out    bytes.Buffer
	update chan struct{} // holds a token when out has changed
}

func (p *program) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case p.update <- struct{}{}:
	default:
	}
	return p.out.Write(b)
}

func (p *program) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

// start starts a program in the directory work, which has the certificates. It is
// killed when the test ends.
func start(t *testing.T, bin, work, name string, args ...string) *program {
	t.Helper()
	p := &program{t: t, name: name, done: make(chan error, 1), update: make(chan struct{}, 1)}
	cmd := exec.Command(executable(bin, name), args...)
	cmd.Dir = work
	cmd.Stdout, cmd.Stderr = p, p
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		p.done <- cmd.Wait()
		close(ended)
	}()
	cleanup.Register(t, func() {
		_ = cmd.Process.Kill()
		<-ended
	})
	return p
}

// prints waits until the output of the program matches want, and returns the
// match; nil when it does not.
func (p *program) prints(want string) []string {
	p.t.Helper()
	re := regexp.MustCompile(want)
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		if m := re.FindStringSubmatch(p.output()); m != nil {
			return m
		}
		select {
		case <-p.update:
		case err := <-p.done:
			// Wait returns once the output is complete.
			if m := re.FindStringSubmatch(p.output()); m != nil {
				return m
			}
			p.t.Errorf("%s ended (%v) without %q:\n%s", p.name, err, want, p.output())
			return nil
		case <-timer.C:
			p.t.Errorf("%s did not print %q within %v:\n%s", p.name, want, limit, p.output())
			return nil
		}
	}
}

// ends waits until the program has ended, without an error and with want in its
// output.
func (p *program) ends(want string) {
	p.t.Helper()
	select {
	case err := <-p.done:
		if err != nil {
			p.t.Errorf("%s: %v:\n%s", p.name, err, p.output())
		} else if !regexp.MustCompile(want).MatchString(p.output()) {
			p.t.Errorf("%s did not print %q:\n%s", p.name, want, p.output())
		}
	case <-time.After(limit):
		p.t.Errorf("%s did not end within %v:\n%s", p.name, limit, p.output())
	}
}

// plant starts a server with what the servers of the examples lack: values and
// events in a history, a structure and servers to discover. It returns its URL.
func plant(t *testing.T, work string) string {
	t.Helper()
	fs := flag.NewFlagSet("plant", flag.ContinueOnError)
	flags := setup.ServerFlags(fs)
	if err := fs.Parse([]string{"-port", "0"}); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	srv, err := flags.New(server.WithLocalDiscoveryServer())
	if err != nil {
		t.Fatal(err)
	}
	ns := server.NewNodeNameSpace(srv, "urn:example:programs")
	srv.Node(ua.NewNumericNodeID(0, id.ObjectsFolder)).AddRef(ns.Objects(), id.HasComponent, true)
	ns.AddNewVariableStringNode("Text", "unwritten")
	encoding := ua.NewNumericNodeID(4, 2038)
	ua.RegisterExtensionObject(encoding, new(udt))
	ns.AddNewVariableStringNode("Structure", ua.NewExtensionObject(&udt{AlarmAck: 7, E1: true, ManOut: 1.5}))

	h := server.NewHistorian()
	v := ns.AddNewVariableStringNode("History", 21.5)
	h.EnableNode(v.ID(), 0)
	for i := range 3 {
		h.RecordValue(v.ID(), &ua.DataValue{
			EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:           ua.MustVariant(20.5 + float64(i)),
			SourceTimestamp: time.Now().Add(time.Duration(i-10) * time.Minute),
		})
	}
	pump := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "Pump"), "Pump")
	ns.AddNode(pump)
	h.EnableEvents(pump.ID(), 0)
	srv.SetHistorian(h)
	if err := srv.EnableEventHistory(pump.ID(), server.EventHistoryOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			srv.ReportEvent(&server.BaseEvent{SourceNode: pump.ID(), SourceName: "Pump", Message: ua.NewLocalizedText("pump started"), Severity: 500})
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	cleanup.Register(t, func() {
		close(stop)
		wg.Wait()
		_ = srv.Close()
	})
	return srv.URLs()[0]
}
