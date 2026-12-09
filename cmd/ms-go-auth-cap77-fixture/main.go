// Explicit disposable Auth owner operator command, never part of server startup.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/example/auth-service/internal/domain"
	repo "github.com/example/auth-service/internal/infrastructure/persistence/postgres"
	"github.com/example/auth-service/internal/usecase"
	"github.com/jackc/pgx/v5/pgxpool"
)

func loopback(host string) bool { return host == "127.0.0.1" || host == "::1" }

func verifyStudent(ctx context.Context, origin, bearer string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || !loopback(u.Hostname()) || u.Port() == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || bearer == "" || strings.ContainsAny(bearer, " \r\n\t") {
		return "", domain.ErrCAP77ConsentFixtureDenied
	}
	body, _ := json.Marshal(map[string]string{"token": bearer})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/api/v1/auth/verify", bytes.NewReader(body))
	if err != nil {
		return "", domain.ErrCAP77ConsentFixtureDenied
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return "", domain.ErrCAP77ConsentFixtureDenied
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	var result struct {
		UserID string `json:"user_id"`
	}
	if err != nil || response.StatusCode != http.StatusOK || len(raw) > 8192 || json.Unmarshal(raw, &result) != nil || result.UserID == "" {
		return "", domain.ErrCAP77ConsentFixtureDenied
	}
	return result.UserID, nil
}

func run(ctx context.Context, env func(string) string, out io.Writer) error {
	in := domain.CAP77ConsentFixture{RunID: env("HELP74_ISOLATED_RUN"), StudentID: env("CAP77_OAUTH_STUDENT_ID"), DBUser: env("CAP77_AUTH_DB_USER")}
	if !in.Valid() || env("APP_ENV") != "local-operator" || env("CAP77_AUTH_CONSENT_APPROVAL") != "DISPOSABLE_ONLY:"+in.RunID {
		return domain.ErrCAP77ConsentFixtureDenied
	}
	cfg, err := pgxpool.ParseConfig(env("CAP77_AUTH_DATABASE_URL"))
	if err != nil || cfg.ConnConfig.Database != in.Database() || cfg.ConnConfig.User != in.DBUser ||
		!loopback(cfg.ConnConfig.Host) || cfg.ConnConfig.Port == 0 {
		return domain.ErrCAP77ConsentFixtureDenied
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if !loopback(fallback.Host) || fallback.Port != cfg.ConnConfig.Port {
			return domain.ErrCAP77ConsentFixtureDenied
		}
	}
	student, err := verifyStudent(ctx, env("CAP77_AUTH_ORIGIN"), env("CAP77_OAUTH_STUDENT_TOKEN"))
	if err != nil || student != in.StudentID {
		return domain.ErrCAP77ConsentFixtureDenied
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("CAP77 fixture database unavailable")
	}
	defer pool.Close()
	receipt, err := usecase.PrepareCAP77Consents(ctx, repo.CAP77ConsentFixtureRepository{Pool: pool}, in, student)
	if err != nil {
		return domain.ErrCAP77ConsentFixtureDenied
	}
	return json.NewEncoder(out).Encode(receipt)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "CAP77 fixture accepts private environment only")
		os.Exit(1)
	}
	if err := run(ctx, os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
