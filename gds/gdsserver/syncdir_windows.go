// SPDX-License-Identifier: MIT

package gdsserver

import "os"

// syncDir does not make a rename in dir durable: Windows refuses to flush a
// directory. A rename survives a crash of the process there, not necessarily a
// power loss, and only a directory that is gone is an error.
func syncDir(dir string) error {
	_, err := os.Stat(dir)
	return err
}
