// SPDX-License-Identifier: MIT

// Package rnd gives random bytes from the system's source. Since Go 1.24 crypto/rand.Read never
// returns an error (when the system has no randomness the program stops, which is all that can be
// done safely), so there is nothing for a caller to check or to panic about.
package rnd

import "crypto/rand"

// Bytes is n random bytes.
func Bytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // cannot fail: Go 1.24, crypto/rand.Read
	return b
}
