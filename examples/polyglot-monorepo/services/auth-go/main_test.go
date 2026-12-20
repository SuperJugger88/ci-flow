package main

import "testing"

func TestVerifyToken(t *testing.T) {
	if !VerifyToken("12345678") {
		t.Fatal("expected 8-char token to be valid")
	}
	if VerifyToken("short") {
		t.Fatal("expected short token to be rejected")
	}
}
