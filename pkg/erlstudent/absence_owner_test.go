//go:build erl_student_test

package erlstudent

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestAbsenceOwnerScope(t *testing.T) {
	ctx := context.Background()
	o := AbsenceOwner{Plan: strings.Repeat("a", 64), Lease: strings.Repeat("b", 64), Report: strings.Repeat("c", 64), AuthRevision: strings.Repeat("d", 40), UserRevision: strings.Repeat("e", 40)}
	v := Observation{Tier: "TEST", Role: "student", Isolated: true, DataReady: true, Scope: Scope{Namespace: "erl-erl-accept-86", Action: "seed", Status: "NEW_USER", DataSHA256: o.Report, RunID: runID("seed", o.Plan, o.Lease), AuthRevision: o.AuthRevision, UserRevision: o.UserRevision}}
	o.Observe = func(context.Context) (Observation, error) { return v, nil }
	o.Current = func(context.Context, Decision) bool { return true }
	o.Resolve = func(context.Context) (Decision, error) { return Decision{Plan: o.Plan, Lease: o.Lease}, nil }
	if _, err := o.resolve(ctx, "absence"); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"activate", "read", "seed"} {
		if _, err := o.resolve(ctx, a); err == nil {
			t.Fatal(a)
		}
	}
	v.DataReady = false
	if _, err := o.resolve(ctx, "absence"); err == nil {
		t.Fatal("unready")
	}
	v.DataReady = true
	v.DataSHA256 = strings.Repeat("9", 64)
	if _, err := o.resolve(ctx, "absence"); err == nil {
		t.Fatal("foreign report")
	}
}

func TestOwnerFormat(t *testing.T) {
	o := AbsenceOwner{Signer: []byte("synthetic")}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if fmt.Sprintf(format, o) != "[redacted]" {
			t.Fatal("owner not redacted")
		}
	}
}
