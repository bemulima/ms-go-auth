package repo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMCPFixtureDBRejectsCanonicalOrInsecureBinding(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db.json")
	b := mcpFixtureDB{Schema: "verification-owner-db.v1", Namespace: "test-run", Owner: "ms-go-auth", Host: "127.0.0.1", Port: 15432, Database: "verification_test_run_auth", User: "verification_test_run_auth_operator", Password: "synthetic-fixture-password-1234"}
	write := func(v mcpFixtureDB) {
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(b)
	if got, err := readMCPFixtureDB(p, b.Namespace); err != nil || got != b {
		t.Fatal("valid binding rejected")
	}
	for _, change := range []func(*mcpFixtureDB){func(v *mcpFixtureDB) { v.Database = "lw_auth" }, func(v *mcpFixtureDB) { v.Host = "example.com" }, func(v *mcpFixtureDB) { v.User = "postgres" }, func(v *mcpFixtureDB) { v.Owner = "ms-go-rbac" }, func(v *mcpFixtureDB) { v.Namespace = "foreign" }} {
		bad := b
		change(&bad)
		write(bad)
		if _, err := readMCPFixtureDB(p, b.Namespace); err == nil {
			t.Fatal("foreign binding accepted")
		}
	}
	write(b)
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readMCPFixtureDB(p, b.Namespace); err == nil {
		t.Fatal("public binding accepted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	link := p + ".link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readMCPFixtureDB(link, b.Namespace); err == nil {
		t.Fatal("symlink accepted")
	}
}
func TestMCPFixtureExactArray(t *testing.T) {
	if !exactFixtureArray(`["courses:read"]`, "courses:read") {
		t.Fatal("expected exact array")
	}
	for _, raw := range []string{`[]`, `null`, `["courses:read","profile:read"]`, `["courses:read courses:write"]`} {
		if exactFixtureArray(raw, "courses:read") {
			t.Fatal("accepted expanded grant")
		}
	}
}
