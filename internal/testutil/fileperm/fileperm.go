// SPDX-License-Identifier: MIT

// Package fileperm checks the permission bits of files in tests.
package fileperm

import (
	"io/fs"
	"runtime"
	"testing"
)

// Require checks that the permission bits of fi are want. Windows has none: what
// a file is open to follows from the access control list of its directory there.
func Require(t testing.TB, want fs.FileMode, fi fs.FileInfo) {
	t.Helper()
	if got := fi.Mode().Perm(); runtime.GOOS != "windows" && got != want {
		t.Fatalf("%s has mode %04o; want %04o", fi.Name(), got, want)
	}
}
