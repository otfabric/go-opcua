// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// answer serves the commands of measure on the standard input until it ends.
// ready is the first line of the process, changes what its clients got.
func answer(ready string, changes func() []int64) error {
	fmt.Println(ready)
	in := bufio.NewScanner(os.Stdin)
	var cpu *os.File
	for in.Scan() {
		command, file, _ := strings.Cut(in.Text(), " ")
		var err error
		switch command {
		case "sample":
			s := sample{CPU: cpuTime()}
			if changes != nil {
				s.Changes = changes()
			}
			var b []byte
			if b, err = json.Marshal(s); err == nil {
				fmt.Println(string(b))
				continue
			}
		case "cpuprofile":
			if file == "" {
				pprof.StopCPUProfile()
				err = cpu.Close()
			} else if cpu, err = os.Create(file); err == nil {
				err = pprof.StartCPUProfile(cpu)
			}
		case "allocprofile":
			err = writeAllocs(file)
		default:
			err = fmt.Errorf("unknown command %q", command)
		}
		if err != nil {
			fmt.Println(err)
			continue
		}
		fmt.Println("ok")
	}
	return in.Err()
}

func writeAllocs(file string) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	runtime.GC()
	if err := pprof.Lookup("allocs").WriteTo(f, 0); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// cpuTime is the user and system time of this process.
func cpuTime() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// rssOf is the resident memory of the process pid, in bytes.
func rssOf(pid int) (int64, error) {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	kb, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return kb << 10, err
}
