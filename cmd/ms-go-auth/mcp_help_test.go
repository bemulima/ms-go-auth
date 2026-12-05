package main

import (
	"github.com/example/auth-service/internal/domain"
	"slices"
	"testing"
)

func TestHelpScopesCeilingIsOptIn(t *testing.T) {
	for _, private := range []bool{false, true} {
		for _, write := range []bool{false, true} {
			off := approvedMCPStudentScopeCeilingWithHelp(write, private, false)
			on := approvedMCPStudentScopeCeilingWithHelp(write, private, true)
			if slices.Contains(off, "help:read") || slices.Contains(off, "help:search") {
				t.Fatal("Help scopes enabled by default")
			}
			if !slices.Contains(on, "help:read") || !slices.Contains(on, "help:search") || !domain.ValidMCPStudentRequestedScopes(on) {
				t.Fatal("invalid Help scope ceiling")
			}
		}
	}
}
