package repo

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/example/auth-service/internal/domain"
)

type mcpFixtureOperator struct{ path string }

func NewMCPFixtureOperator(path string) domain.MCPFixtureStore {
	return &mcpFixtureOperator{path: path}
}

func (r *mcpFixtureOperator) ApplyMCPFixture(ctx context.Context, namespace string, p domain.MCPFixtureCommand, disable bool) (domain.MCPFixtureReceipt, error) {
	var empty domain.MCPFixtureReceipt
	db, err := openMCPFixtureDB(ctx, r.path, namespace)
	if err != nil {
		return empty, err
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return empty, errMCPFixtureDB
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, "SET LOCAL statement_timeout = '10s'"); err != nil {
		return empty, errMCPFixtureDB
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "verification-mcp-client:"+p.ClientID); err != nil {
		return empty, errMCPFixtureDB
	}
	var verified bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM public.auth_user u WHERE u.id=$1::uuid AND u.email=$2 AND u.email_verified AND NOT EXISTS (SELECT 1 FROM public.auth_signup_completion s WHERE s.principal_id=u.id AND s.state<>'completed'))`, p.StudentID, p.Email).Scan(&verified) != nil || !verified {
		return empty, errMCPFixtureDB
	}
	out := domain.MCPFixtureReceipt{ClientID: p.ClientID, ConsentID: p.ConsentID, StudentID: p.StudentID, Resource: p.Resource}
	var resource, redirects, scopes string
	var disabled bool
	err = tx.QueryRowContext(ctx, `SELECT resource_uri,array_to_json(redirect_uris)::text,array_to_json(allowed_scopes)::text,disabled_at IS NOT NULL FROM public.auth_mcp_client WHERE client_id=$1 FOR UPDATE`, p.ClientID).Scan(&resource, &redirects, &scopes, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		if disable {
			out.Status = "absent"
			if tx.Commit() != nil {
				return empty, errMCPFixtureDB
			}
			return out, nil
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.auth_mcp_client(client_id,resource_uri,redirect_uris,allowed_scopes) VALUES ($1,$2,ARRAY[$3]::text[],ARRAY['courses:read']::text[])`, p.ClientID, p.Resource, p.RedirectURI); err != nil {
			return empty, errMCPFixtureDB
		}
		if err = tx.QueryRowContext(ctx, `INSERT INTO public.auth_mcp_consent(id,student_id,client_id,resource_uri,granted_scopes,expires_at) VALUES ($1::uuid,$2::uuid,$3,$4,ARRAY['courses:read']::text[],clock_timestamp()+interval '30 minutes') RETURNING expires_at`, p.ConsentID, p.StudentID, p.ClientID, p.Resource).Scan(&out.ExpiresAt); err != nil {
			return empty, errMCPFixtureDB
		}
	} else {
		if err != nil || resource != p.Resource || !exactFixtureArray(redirects, p.RedirectURI) || !exactFixtureArray(scopes, "courses:read") || (!disable && disabled) {
			return empty, errMCPFixtureDB
		}
		rows, e := tx.QueryContext(ctx, `SELECT id::text,student_id::text,resource_uri,array_to_json(granted_scopes)::text,expires_at,revoked_at IS NOT NULL,expires_at>clock_timestamp() FROM public.auth_mcp_consent WHERE client_id=$1 FOR UPDATE`, p.ClientID)
		if e != nil {
			return empty, errMCPFixtureDB
		}
		var cid, sid, res, granted string
		var revoked, current bool
		if !rows.Next() || rows.Scan(&cid, &sid, &res, &granted, &out.ExpiresAt, &revoked, &current) != nil || rows.Next() || rows.Err() != nil {
			rows.Close()
			return empty, errMCPFixtureDB
		}
		rows.Close()
		if cid != p.ConsentID || sid != p.StudentID || res != p.Resource || !exactFixtureArray(granted, "courses:read") || (!disable && (revoked || !current)) {
			return empty, errMCPFixtureDB
		}
		if disable {
			if _, err = tx.ExecContext(ctx, `UPDATE public.auth_mcp_consent SET revoked_at=clock_timestamp() WHERE id=$1::uuid AND revoked_at IS NULL`, p.ConsentID); err != nil {
				return empty, errMCPFixtureDB
			}
			if _, err = tx.ExecContext(ctx, `UPDATE public.auth_mcp_client SET disabled_at=clock_timestamp() WHERE client_id=$1 AND disabled_at IS NULL`, p.ClientID); err != nil {
				return empty, errMCPFixtureDB
			}
		}
	}
	out.Status = "prepared"
	if disable {
		out.Status = "disabled"
	}
	out.ExpiresAt = out.ExpiresAt.UTC().Truncate(time.Microsecond)
	if err = tx.Commit(); err != nil {
		return empty, errMCPFixtureDB
	}
	return out, nil
}

func exactFixtureArray(raw, want string) bool {
	var values []string
	return json.Unmarshal([]byte(raw), &values) == nil && len(values) == 1 && values[0] == want
}
