// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"testing"
	"time"
)

func TestNoncesAreBoundedAndRefuseRatherThanEvict(t *testing.T) {
	n := newNonces(5 * time.Second) // kept 10 s
	n.limit, n.perKey = 10, 10
	now := time.Unix(1000, 0)
	if n.take("k", "n", now) != nonceTaken || n.take("k", "n", now) != nonceReplayed || n.take("other", "n", now) != nonceTaken {
		t.Fatal("first take, replay, other key")
	}
	for i := 0; i < 8; i++ {
		if n.take("k", fmt.Sprintf("n%d", i), now) != nonceTaken {
			t.Fatalf("n%d not taken", i)
		}
	}
	if n.take("k", "late", now) != nonceFull {
		t.Fatal("a full cache must refuse a new nonce")
	}
	if len(n.seen) != 10 {
		t.Fatalf("kept %d, want 10", len(n.seen))
	}
	// None went before its time: all ten are still replays.
	if n.take("k", "n", now.Add(9*time.Second)) != nonceReplayed || n.take("k", "n7", now.Add(9*time.Second)) != nonceReplayed {
		t.Fatal("a nonce went before its time")
	}
	// The window is over: they go, and room is made.
	later := now.Add(11 * time.Second)
	if n.take("k", "n", later) != nonceTaken {
		t.Fatal("not taken after the window")
	}
	if len(n.seen) != 1 || len(n.order)-n.head != 1 {
		t.Fatalf("kept %d (queue %d), want 1", len(n.seen), len(n.order)-n.head)
	}
}

func TestOneKeyCannotFillTheNoncesForTheOthers(t *testing.T) {
	n := newNonces(5 * time.Second)
	n.limit, n.perKey = 8, 6
	now := time.Unix(1000, 0)
	for i := 0; i < 6; i++ {
		if n.take("noisy", fmt.Sprintf("n%d", i), now) != nonceTaken {
			t.Fatalf("n%d not taken", i)
		}
	}
	if n.take("noisy", "n6", now) != nonceFull {
		t.Fatal("a key past its share must be refused")
	}
	if n.take("quiet", "n6", now) != nonceTaken || n.take("noisy", "n0", now.Add(time.Second)) != nonceReplayed {
		t.Fatal("the others get in, and the noisy one's own are replays")
	}
	if n.take("noisy", "n7", now.Add(11*time.Second)) != nonceTaken || n.held["noisy"] != 1 || n.held["quiet"] != 0 {
		t.Fatalf("its share is given back with the window: %v", n.held)
	}
}

func TestNoncesQueueGivesTheFrontBack(t *testing.T) {
	n := newNonces(time.Second)
	now := time.Unix(1000, 0)
	for i := 0; i < 5000; i++ {
		n.take("k", fmt.Sprint(i), now)
	}
	n.take("k", "after", now.Add(3*time.Second))
	if len(n.seen) != 1 || len(n.order) > 2 {
		t.Fatalf("kept %d, queue %d", len(n.seen), len(n.order))
	}
}
