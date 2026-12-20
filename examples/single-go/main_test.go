package main

import (
	"strings"
	"testing"
)

func TestStatusPayload(t *testing.T) {
	got := statusPayload()
	if !strings.Contains(got, `"status":"ok"`) {
		t.Fatalf("unexpected payload: %s", got)
	}
}
