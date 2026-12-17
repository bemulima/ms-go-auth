//go:build erl_student_test

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	var r report
	r.Schema = "erl-student-data.v1"
	r.Plan.Epic = "ERL-ACCEPT-86"
	r.Plan.Grant = strings.Repeat("a", 64)
	r.Plan.Server = strings.Repeat("d", 64)
	r.Plan.Scenario = strings.Repeat("b", 64)
	r.Plan.Generation = 572
	r.Checked = 10
	r.Plan.Expires = 15
	r.Checks = map[string]bool{"auth": true, "user": true, "rbac": true}
	raw, _ := json.Marshal(r)
	b := binding{fmt.Sprintf("%x", sha256.Sum256(raw)), r.Plan.Grant, r.Plan.Server, r.Plan.Scenario, 572}
	if !verify(raw, b, 11) || verify(raw, b, 15) || verify(raw, b, 9) || verify(append(raw, 32), b, 11) {
		t.Fatal("binding")
	}
	b.Generation++
	if verify(raw, b, 11) {
		t.Fatal("generation")
	}
	b.Generation--
	r.Checks[service] = false
	raw, _ = json.Marshal(r)
	b.Report = fmt.Sprintf("%x", sha256.Sum256(raw))
	if verify(raw, b, 11) {
		t.Fatal("negative check")
	}
}
