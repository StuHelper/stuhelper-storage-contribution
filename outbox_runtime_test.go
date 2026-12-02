package contribution_test

import (
	"database/sql"
	"errors"
	"fmt"
	contribution "github.com/StuHelper/stuhelper-storage-contribution"
	cp "github.com/StuHelper/stuhelper-storage-contribution/postgres"
	"os"
	"testing"
)

const historicalOutboxFixture = `CREATE TABLE contribution.outbox (
	id text PRIMARY KEY, data jsonb NOT NULL, delivered boolean NOT NULL DEFAULT false, sent_at timestamptz
)`

func TestRuntimePrivilegeIsolationChecks(t *testing.T) {
	h := newFixture(t)
	dsn := os.Getenv("STUHELPER_CONTRIBUTION_TEST_DSN")
	var dbName string
	must(t, h.admin.QueryRow(`SELECT current_database()`).Scan(&dbName))

	checkRole := func(name, setupSQL string) error {
		t.Helper()
		role := dbName + "_" + name
		_, e := h.admin.Exec(fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE ON SCHEMA contribution TO %s;
GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA contribution TO %s;
REVOKE UPDATE,DELETE ON contribution.audit FROM %s;
REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON contribution.audit_retention FROM %s;
%s`, role, role, role, role, role, fmt.Sprintf(setupSQL, role)))
		must(t, e)
		t.Cleanup(func() {
			_, _ = h.admin.Exec(`REVOKE ALL ON ALL TABLES IN SCHEMA contribution FROM ` + role)
			_, _ = h.admin.Exec(`REVOKE ALL ON SCHEMA contribution FROM ` + role)
			_, _ = h.admin.Exec(`DROP OWNED BY ` + role)
			_, _ = h.admin.Exec(`DROP ROLE IF EXISTS ` + role)
		})
		db, e := sql.Open("pgx", dsn+" dbname="+dbName+" user="+role)
		must(t, e)
		defer db.Close()
		return (&cp.Repository{DB: db}).CheckRuntime(h.ctx)
	}

	if e := checkRole("write_epoch", `GRANT UPDATE ON contribution.audit_retention TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatal(e)
	}
	if e := checkRole("truncate_audit", `GRANT TRUNCATE ON contribution.audit TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatalf("expected ErrDenied when runtime has TRUNCATE on contribution.audit, got %v", e)
	}
	if e := checkRole("create_schema", `GRANT CREATE ON SCHEMA contribution TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatalf("expected ErrDenied when runtime has CREATE on contribution schema, got %v", e)
	}
	_, e := h.admin.Exec(`CREATE SCHEMA IF NOT EXISTS reviews; REVOKE ALL ON SCHEMA reviews FROM PUBLIC;`)
	must(t, e)
	if e := checkRole("foreign_reviews", `GRANT USAGE ON SCHEMA reviews TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatalf("expected ErrDenied when runtime has USAGE on reviews schema, got %v", e)
	}
	_, e = h.admin.Exec(`CREATE SCHEMA pgtools`)
	must(t, e)
	if e := checkRole("additional_schema", `GRANT USAGE ON SCHEMA pgtools TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatal(e)
	}
	if e := checkRole("foreign_create", `GRANT CREATE ON SCHEMA reviews TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatal(e)
	}
	if e := checkRole("public_usage", `GRANT USAGE ON SCHEMA public TO %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatalf("expected ErrDenied when runtime has USAGE on public schema, got %v", e)
	}
	if e := checkRole("missing_delete", `REVOKE DELETE ON contribution.replays FROM %s;`); !errors.Is(e, contribution.ErrDenied) {
		t.Fatalf("expected ErrDenied when runtime lacks DELETE on contribution.replays, got %v", e)
	}
}

func TestHistoricalOutboxPreservesDeliveryStateAndOrder(t *testing.T) {
	h := newFixture(t)
	var tableExists bool
	must(t, h.admin.QueryRow(`SELECT to_regclass('contribution.outbox') IS NOT NULL`).Scan(&tableExists))
	if tableExists {
		t.Fatal("a fresh schema must not create the retired outbox")
	}
	_, err := h.admin.Exec(historicalOutboxFixture)
	must(t, err)
	for _, rev := range []int64{3, 1, 2} {
		raw := fmt.Sprintf(`{"subject":"legacy","data":{"revision":%d}}`, rev)
		_, err := h.admin.Exec(`INSERT INTO contribution.outbox(id,data,delivered) VALUES ($1,$2,$3)`, fmt.Sprint(rev), raw, rev == 2)
		must(t, err)
	}
	for range 2 {
		_, err := h.admin.Exec(cp.Schema)
		must(t, err)
	}
	var order, delivered string
	must(t, h.admin.QueryRow(`SELECT string_agg(id,',' ORDER BY seq),string_agg(delivered::text,',' ORDER BY seq)
        FROM contribution.outbox WHERE subject='legacy'`).Scan(&order, &delivered))
	if order != "1,2,3" || delivered != "false,true,false" {
		t.Fatalf("historical replay was reordered or marked delivered: order=%q delivery=%q", order, delivered)
	}
}
