// SPDX-License-Identifier: MIT

package rnd

import (
	"bytes"
	"testing"
)

func TestBytes(t *testing.T) {
	a, b := Bytes(32), Bytes(32)
	if len(a) != 32 || bytes.Equal(a, b) || bytes.Equal(a, make([]byte, 32)) {
		t.Fatalf("%x %x", a, b)
	}
	if len(Bytes(0)) != 0 {
		t.Fatal("not empty")
	}
}
