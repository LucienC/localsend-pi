package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func TestPerClientLockout(t *testing.T) {
	l := &Limiter{MaxPerKey: 3, Lockout: time.Hour, MaxGlobal: 100, GlobalWindow: time.Hour}
	for i := 0; i < 3; i++ {
		if !l.Allowed("a") {
			t.Fatalf("locked after %d tries", i)
		}
		l.Fail("a")
	}
	if l.Allowed("a") {
		t.Fatal("client not locked out")
	}
	if !l.Allowed("b") {
		t.Fatal("another client was locked out")
	}
}

func TestSuccessResetsCounter(t *testing.T) {
	l := &Limiter{MaxPerKey: 3, Lockout: time.Hour, MaxGlobal: 100, GlobalWindow: time.Hour}
	l.Fail("a")
	l.Fail("a")
	l.Success("a")
	l.Fail("a")
	l.Fail("a")
	if !l.Allowed("a") {
		t.Fatal("counter was not reset by a success")
	}
}

func TestGlobalCapBlocksEveryone(t *testing.T) {
	l := &Limiter{MaxPerKey: 100, Lockout: time.Hour, MaxGlobal: 5, GlobalWindow: time.Hour}
	for i := 0; i < 5; i++ {
		l.Fail(fmt.Sprint("client", i)) // five different clients, one try each
	}
	if l.Allowed("brand-new") {
		t.Fatal("global cap did not block a new client")
	}
}

func TestGlobalWindowExpires(t *testing.T) {
	l := &Limiter{MaxPerKey: 100, Lockout: time.Hour, MaxGlobal: 2, GlobalWindow: 50 * time.Millisecond}
	l.Fail("a")
	l.Fail("b")
	if l.Allowed("c") {
		t.Fatal("should be blocked")
	}
	time.Sleep(80 * time.Millisecond)
	if !l.Allowed("c") {
		t.Fatal("still blocked after the window")
	}
}
