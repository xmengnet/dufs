package utils

import (
	"reflect"
	"testing"
)

func TestIsHidden(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		patterns []string
		want     bool
	}{
		{"Hidden by glob dot", ".git", []string{".*"}, true},
		{"Hidden exact match", "tmp", []string{"tmp", "*.log"}, true},
		{"Hidden by extension", "test.log", []string{"tmp", "*.log"}, true},
		{"Not hidden", "README.md", []string{"tmp", "*.log"}, false},
		{"Hidden folder by slash", "folder/", []string{"*/"}, true},   // simulated trailing slash check
		{"Not hidden ext case", "test.LOG", []string{"*.log"}, false}, // Case sensitive if FS is
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsHidden(tt.path, tt.patterns)
			if got != tt.want {
				t.Errorf("IsHidden(%v, %v) = %v; want %v", tt.path, tt.patterns, got, tt.want)
			}
		})
	}
}

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		target  string
		want    bool
	}{
		{"Match all", "*", "file.txt", true},
		{"Match extension", "*.txt", "file.txt", true},
		{"Prefix match", "file.*", "file.txt", true},
		{"Middle wildcard", "f*e.txt", "file.txt", true},
		{"Single character", "file.?xt", "file.txt", true},
		{"Mismatch extension", "*.md", "file.txt", false},
		{"Exact match", "file.txt", "file.txt", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GlobMatch(tt.pattern, tt.target)
			if got != tt.want {
				t.Errorf("GlobMatch(%v, %v) = %v; want %v", tt.pattern, tt.target, got, tt.want)
			}
		})
	}
}

func TestParseRange(t *testing.T) {
	fileSize := uint64(500)
	tests := []struct {
		name       string
		reqRange   string
		wantRanges [][2]uint64
	}{
		{"Standard range", "bytes=0-499", [][2]uint64{{0, 499}}},
		{"Continuous from zero", "bytes=0-", [][2]uint64{{0, 499}}},
		{"From middle", "bytes=299-", [][2]uint64{{299, 499}}},
		{"Last N bytes", "bytes=-300", [][2]uint64{{200, 499}}},
		{"Exactly entire file", "bytes=0-500", nil},
		{"Out of bound range", "bytes=500-", nil},
		{"Out of backward bound", "bytes=-501", nil},
		{"Multipart range", "bytes=0-199, 100-399, 400-, -200", [][2]uint64{{0, 199}, {100, 399}, {400, 499}, {300, 499}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseRange(tt.reqRange, fileSize)
			if !reflect.DeepEqual(got, tt.wantRanges) {
				t.Errorf("ParseRange(%v) = %v; want %v", tt.reqRange, got, tt.wantRanges)
			}
		})
	}
}
