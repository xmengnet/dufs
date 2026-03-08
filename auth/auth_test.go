package auth

import (
	"reflect"
	"testing"
)

func TestSplitAccountPaths(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantUser  string
		wantPaths string
		wantOk    bool
	}{
		{"Standard user and multiple paths", "admin:123@/dir1:rw,/dir2", "admin:123", "/dir1:rw,/dir2", true},
		{"No paths string", "user:pass@", "", "", false},
		{"No username just paths", "@/dir1:rw", "", "/dir1:rw", true},
		{"Invalid format no at", "invalidformat", "", "", false},
		{"Empty string", "", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, paths, ok := splitAccountPaths(tt.input)
			if ok != tt.wantOk || user != tt.wantUser || paths != tt.wantPaths {
				t.Errorf("splitAccountPaths(%q) = %q, %q, %v; want %q, %q, %v",
					tt.input, user, paths, ok, tt.wantUser, tt.wantPaths, tt.wantOk)
			}
		})
	}
}

func TestSplitRules(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{"Duplicate and messy", []string{"/dir1:rw,/dir2", "/dir3"}, []string{"/dir1:rw,/dir2", "/dir3"}},
		{"Trailing rw handling", []string{"/dir1:rw"}, []string{"/dir1:rw"}},
		{"Empty rule array", []string{""}, []string{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := splitRules(tt.input)
			if len(got) != len(tt.want) && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitRules(%v) = %v; want %v", tt.input, got, tt.want)
			}
		})
	}
}
