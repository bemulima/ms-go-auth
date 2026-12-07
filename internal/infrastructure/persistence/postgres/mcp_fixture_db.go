package repo

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

var errMCPFixtureDB = errors.New("disposable MCP fixture database denied")
var mcpFixtureNamespace = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type mcpFixtureDB struct {
	Schema    string `json:"schema"`
	Namespace string `json:"namespace"`
	Owner     string `json:"owner"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Database  string `json:"database"`
	User      string `json:"user"`
	Password  string `json:"password"`
}

func readMCPFixtureDB(path, namespace string) (mcpFixtureDB, error) {
	var b mcpFixtureDB
	if !filepath.IsAbs(path) || !mcpFixtureNamespace.MatchString(namespace) {
		return b, errMCPFixtureDB
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return b, errMCPFixtureDB
	}
	defer func() { _ = file.Close() }()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() <= 0 || st.Size() > 4096 {
		return b, errMCPFixtureDB
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() {
		return b, errMCPFixtureDB
	}
	dec := json.NewDecoder(io.LimitReader(file, 4097))
	dec.DisallowUnknownFields()
	if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF {
		return mcpFixtureDB{}, errMCPFixtureDB
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(st, after) || st.Size() != after.Size() || st.ModTime() != after.ModTime() {
		return mcpFixtureDB{}, errMCPFixtureDB
	}
	db := "verification_" + strings.ReplaceAll(namespace, "-", "_") + "_auth"
	if b.Schema != "verification-owner-db.v1" || b.Namespace != namespace || b.Owner != "ms-go-auth" || b.Host != "127.0.0.1" || b.Port < 1 || b.Port > 65535 || b.Database != db || b.User != db+"_operator" || len(b.Password) < 24 || len(b.Password) > 1024 || strings.ContainsAny(b.Password, "\x00\r\n") {
		return mcpFixtureDB{}, errMCPFixtureDB
	}
	return b, nil
}

// The CLI composition registers pgx. There is no ambient DSN, config fallback,
// migration, network discovery or superuser connection in this operator.
func openMCPFixtureDB(ctx context.Context, path, namespace string) (*sql.DB, error) {
	b, err := readMCPFixtureDB(path, namespace)
	if err != nil {
		return nil, err
	}
	for _, v := range os.Environ() {
		if strings.HasPrefix(v, "PG") {
			return nil, errMCPFixtureDB
		}
	}
	dsn := url.URL{Scheme: "postgres", Host: b.Host + ":" + strconv.Itoa(b.Port), Path: "/" + b.Database, User: url.UserPassword(b.User, b.Password), RawQuery: "sslmode=disable&connect_timeout=5"}
	db, err := sql.Open("pgx", dsn.String())
	if err != nil {
		return nil, errMCPFixtureDB
	}
	db.SetMaxOpenConns(1)
	var database, actor string
	var elevated bool
	if db.QueryRowContext(ctx, "SELECT current_database(), current_user, (SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user)").Scan(&database, &actor, &elevated) != nil || database != b.Database || actor != b.User || elevated {
		_ = db.Close()
		return nil, errMCPFixtureDB
	}
	return db, nil
}
