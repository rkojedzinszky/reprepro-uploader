package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractToken(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{
			name:   "valid",
			header: "bearer abc.def",
			want:   "abc.def",
		},
		{
			name:   "case insensitive scheme",
			header: "Bearer abc.def",
			want:   "abc.def",
		},
		{
			name:   "double space",
			header: "bearer  abc.def",
			want:   "",
		},
		{
			name:   "extra argument",
			header: "bearer abc.def extra",
			want:   "",
		},
		{
			name:   "missing token",
			header: "bearer ",
			want:   "",
		},
		{
			name:   "oversized header",
			header: "bearer " + strings.Repeat("a", 10*1024),
			want:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/upload", nil)
			req.Header.Set(httpAuthorization, tt.header)

			if got := extractToken(req); got != tt.want {
				t.Errorf("extractToken() = %q, want %q", got, tt.want)
			}
		})
	}
}
