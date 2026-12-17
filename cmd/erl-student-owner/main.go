//go:build erl_student_test

// The private report channel cannot dispatch user operations or sign approvals.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const service = "auth"

type report struct {
	Checked int64           `json:"checked_at"`
	Checks  map[string]bool `json:"checks"`
	Plan    struct {
		Epic       string `json:"epic_id"`
		Generation int64  `json:"generation"`
		Scenario   string `json:"scenario"`
		Grant      string `json:"grant"`
		Server     string `json:"server"`
		Expires    int64  `json:"expires_at"`
	} `json:"plan"`
	Schema string `json:"schema"`
}

type binding struct {
	Report, Grant, Server, Scenario string
	Generation                      int64
}

func verify(raw []byte, b binding, now int64) bool {
	var r report
	if len(raw) > 8192 || fmt.Sprintf("%x", sha256.Sum256(raw)) != b.Report || json.Unmarshal(raw, &r) != nil {
		return false
	}
	p := r.Plan
	return r.Schema == "erl-student-data.v1" && p.Epic == "ERL-ACCEPT-86" && p.Generation == b.Generation && b.Generation > 0 &&
		p.Grant == b.Grant && len(b.Grant) == 64 && p.Server == b.Server && len(b.Server) == 64 &&
		p.Scenario == b.Scenario && len(b.Scenario) == 64 && r.Checked > 0 && r.Checked <= now && now < p.Expires &&
		len(r.Checks) == 3 && r.Checks[service] && r.Checks["auth"] && r.Checks["user"] && r.Checks["rbac"]
}

// Only an inherited AF_UNIX socketpair. The trusted parent supplies the
// independent registry binding on stdin and the report on the other channel.
func reportFD() uintptr {
	var n uint
	if _, err := fmt.Sscanf(os.Getenv("ERL_REPORT_FD"), "%d", &n); err != nil || n < 3 || n > 1024 {
		return ^uintptr(0)
	}
	return uintptr(n)
}
func run() bool {
	if len(os.Args) != 1 {
		return false
	}
	var b binding
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 2049))
	if err != nil || len(data) > 2048 || json.Unmarshal(data, &b) != nil {
		return false
	}
	f := os.NewFile(reportFD(), "report")
	if f == nil {
		return false
	}
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return false
	}
	defer c.Close()
	if _, ok := c.(*net.UnixConn); !ok || c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(c, 8193))
	if err != nil || !verify(raw, b, time.Now().Unix()) {
		return false
	}
	_, err = io.Copy(c, bytes.NewBufferString("REPORT_OK "+service+" "+b.Report+"\n"))
	return err == nil
}

func main() {
	if !run() {
		os.Exit(2)
	}
}
