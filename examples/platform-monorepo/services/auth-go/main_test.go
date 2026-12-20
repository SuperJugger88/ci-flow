package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerifyEndpoint(t *testing.T) {
	handler := newAuthHandler("super-secret-token")

	valid := httptest.NewRequest(http.MethodGet, "/verify", nil)
	valid.Header.Set("Authorization", "Bearer super-secret-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, valid)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}

	invalid := httptest.NewRequest(http.MethodGet, "/verify", nil)
	invalid.Header.Set("Authorization", "Bearer wrong-token")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, invalid)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec2.Code)
	}
}
