package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialsNeverAppearInOwnerOutput(t *testing.T) {
	var out, diagnostic bytes.Buffer
	rc := Run(context.Background(), []string{"auth", "login", "--email", "invalid", "--session-out", "unused"}, strings.NewReader(`{"password":"private-sample"}`), &out, &diagnostic)
	if rc == 0 || out.Len() != 0 || strings.Contains(diagnostic.String(), "private-sample") {
		t.Fatalf("unexpected result for invalid login")
	}
}

func TestCredentialOutputDoesNotReplaceExistingFiles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "session")
	if err := privateOutput(file, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := privateOutput(file, []byte("second")); err == nil {
		t.Fatal("expected collision")
	}
	b, err := os.ReadFile(file)
	if err != nil || string(b) != "first" {
		t.Fatal("original output was replaced")
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("credential output permissions")
	}
}
