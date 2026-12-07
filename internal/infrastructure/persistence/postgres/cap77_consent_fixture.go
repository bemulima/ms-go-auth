package repo

import (
	"context"
	"reflect"

	"github.com/example/auth-service/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This owner-only fixture store is never wired into the HTTP server. The
// fixed four synthetic client/consent pairs have no impact on RBAC.
type CAP77ConsentFixtureRepository struct{ Pool *pgxpool.Pool }

func (r CAP77ConsentFixtureRepository) PrepareCAP77Consents(ctx context.Context, in domain.CAP77ConsentFixture) (domain.CAP77ConsentFixtureReceipt, error) {
	var out domain.CAP77ConsentFixtureReceipt
	if r.Pool == nil || !in.Valid() {
		return out, domain.ErrCAP77ConsentFixtureDenied
	}
	tx, err := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var database, cluster, login, session string
	var privileged bool
	if err = tx.QueryRow(ctx, `SELECT current_database(), current_setting('cluster_name'), current_user, session_user,
		rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&database, &cluster, &login, &session, &privileged); err != nil {
		return out, err
	}
	if database != in.Database() || cluster != in.Cluster() || login != in.DBUser || session != login || privileged {
		return out, domain.ErrCAP77ConsentFixtureDenied
	}
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'"); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, "LOCK TABLE public.auth_mcp_client,public.auth_mcp_consent IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return out, err
	}
	var email string
	if err = tx.QueryRow(ctx, "SELECT email FROM public.auth_user WHERE id=$1 FOR SHARE", in.StudentID).Scan(&email); err != nil || email != in.Email() {
		return out, domain.ErrCAP77ConsentFixtureDenied
	}
	clients := in.Clients()
	inserted := 0
	for _, client := range clients {
		tag, err := tx.Exec(ctx, `INSERT INTO public.auth_mcp_client(client_id,resource_uri,redirect_uris,allowed_scopes)
			VALUES($1,$2,$3,$4) ON CONFLICT(client_id) DO NOTHING`, client.ClientID, in.Resource(), []string{client.Redirect}, client.Scopes)
		if err != nil {
			return out, err
		}
		fresh := tag.RowsAffected() == 1
		var resource string
		var redirects, scopes []string
		var active bool
		if err = tx.QueryRow(ctx, `SELECT resource_uri,redirect_uris,allowed_scopes,disabled_at IS NULL
			FROM public.auth_mcp_client WHERE client_id=$1`, client.ClientID).Scan(&resource, &redirects, &scopes, &active); err != nil {
			return out, err
		}
		if resource != in.Resource() || !active || !reflect.DeepEqual(redirects, []string{client.Redirect}) || !reflect.DeepEqual(scopes, client.Scopes) {
			return out, domain.ErrCAP77ConsentFixtureDenied
		}
		var count, matching int
		if err = tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER(WHERE student_id=$2 AND resource_uri=$3 AND granted_scopes=$4::text[]
			AND revoked_at IS NULL AND expires_at>clock_timestamp()) FROM public.auth_mcp_consent WHERE client_id=$1`,
			client.ClientID, in.StudentID, in.Resource(), client.Scopes).Scan(&count, &matching); err != nil {
			return out, err
		}
		if fresh {
			if count != 0 {
				return out, domain.ErrCAP77ConsentFixtureDenied
			}
			if _, err = tx.Exec(ctx, `INSERT INTO public.auth_mcp_consent(student_id,client_id,resource_uri,granted_scopes,expires_at)
				VALUES($1,$2,$3,$4,clock_timestamp()+interval '30 minutes')`, in.StudentID, client.ClientID, in.Resource(), client.Scopes); err != nil {
				return out, err
			}
			inserted++
		} else if count != 1 || matching != 1 {
			// Do not adopt another subject or renew/revive old consent.
			return out, domain.ErrCAP77ConsentFixtureDenied
		}
	}
	if inserted != 0 && inserted != 4 {
		return out, domain.ErrCAP77ConsentFixtureDenied
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return domain.CAP77ConsentFixtureReceipt{Schema: "auth.cap77-consent-fixture.v1", RunID: in.RunID,
		StudentID: in.StudentID, Resource: in.Resource(), Clients: clients, Inserted: inserted}, nil
}
