//go:build windows

package clients

import "os"

// ownedByCurrentUser is not checked on Windows; the write itself fails
// where the account may not replace the file.
func ownedByCurrentUser(os.FileInfo) bool { return true }
