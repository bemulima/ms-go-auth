package domain

import (
	"context"
	"errors"
	"regexp"
)

var ErrCAP77ConsentFixtureDenied = errors.New("CAP77 isolated consent fixture denied")
var cap77ConsentRun = regexp.MustCompile(`^[a-z0-9]{6,20}$`)
var cap77ConsentUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type CAP77ConsentFixture struct {
	RunID     string
	StudentID string
	DBUser    string
}

func (in CAP77ConsentFixture) Database() string { return "lw_help_test_" + in.RunID + "_auth" }
func (in CAP77ConsentFixture) Cluster() string { return "help74-" + in.RunID }
func (in CAP77ConsentFixture) Email() string { return "cap77-" + in.RunID + "-oauth@example.test" }
func (in CAP77ConsentFixture) Resource() string { return "https://cap77-" + in.RunID + ".example.test/mcp" }
func (in CAP77ConsentFixture) Valid() bool {
	return cap77ConsentRun.MatchString(in.RunID) && cap77ConsentUUID.MatchString(in.StudentID) &&
		in.StudentID != "00000000-0000-0000-0000-000000000000" && in.DBUser != ""
}

type CAP77ConsentClient struct {
	Name       string   `json:"name"`
	ClientID   string   `json:"client_id"`
	Redirect   string   `json:"redirect_uri"`
	Scopes     []string `json:"scopes"`
}

func (in CAP77ConsentFixture) Clients() []CAP77ConsentClient {
	specs := []struct { name string; scopes []string }{
		{"read", []string{"help:read"}},
		{"search", []string{"help:search"}},
		{"both", []string{"help:read", "help:search"}},
		{"none", []string{"courses:read"}},
	}
	out := make([]CAP77ConsentClient, 0, len(specs))
	for _, spec := range specs {
		out = append(out, CAP77ConsentClient{Name: spec.name,
			ClientID: "cap77-" + in.RunID + "-" + spec.name,
			Redirect: "http://127.0.0.1:49152/cap77/" + in.RunID + "/" + spec.name,
			Scopes: spec.scopes})
	}
	return out
}

type CAP77ConsentFixtureReceipt struct {
	Schema     string               `json:"schema"`
	RunID      string               `json:"run_id"`
	StudentID  string               `json:"student_id"`
	Resource   string               `json:"resource"`
	Clients    []CAP77ConsentClient `json:"clients"`
	Inserted   int                  `json:"inserted"`
}

type CAP77ConsentFixtureStore interface {
	PrepareCAP77Consents(context.Context, CAP77ConsentFixture) (CAP77ConsentFixtureReceipt, error)
}
