package contribution_test

import (
	contribution "github.com/StuHelper/stuhelper-storage-contribution"
	"slices"
	"testing"
	"time"
)

func TestOwnerWarningsDoNotEnqueueUnconsumedEvents(t *testing.T) {
	h := newFixture(t)
	cfg := h.cfg
	cfg.Policy.RenewalNoticeSeconds = 120
	var err error
	h.s, err = contribution.New(h.repo, h.policy, h.bridge, cfg)
	must(t, err)
	_, err = h.admin.Exec(historicalOutboxFixture)
	must(t, err)
	_, err = h.admin.Exec(`INSERT INTO contribution.outbox(id,data,delivered) VALUES ('historical','{"id":"historical"}',false)`)
	must(t, err)
	request := h.request(t, "one")
	request.Conditions.Until = h.clock.Now().Add(4 * time.Minute)
	created, err := h.s.Create(h.ctx, user, "create", request)
	must(t, err)
	h.run(t)
	if current := h.get(t, created.ID); len(current.Warnings) != 0 {
		t.Fatalf("premature expiry warning: %v", current.Warnings)
	}
	h.clock.Add(3 * time.Minute)
	for range 2 {
		_, err = h.s.Sweep(h.ctx, 100, "")
		must(t, err)
	}
	active := h.get(t, created.ID)
	if !slices.Equal(active.Warnings, []string{"consent_expiring_soon"}) {
		t.Fatalf("owner did not get current expiry warning: %v", active.Warnings)
	}
	operations, err := h.s.Operations(h.ctx, operator, 10, "")
	must(t, err)
	if len(operations.Items) != 1 || len(operations.Items[0].Warnings) != 0 {
		t.Fatalf("owner's warning escaped the private view: %+v", operations)
	}
	var total, unchanged, audits int
	must(t, h.admin.QueryRow(`SELECT count(*),count(*) FILTER(WHERE id='historical' AND NOT delivered AND sent_at IS NULL AND data='{"id":"historical"}'::jsonb),
		(SELECT count(*) FROM contribution.audit WHERE audit_target=$1)
		FROM contribution.outbox`, created.ID).Scan(&total, &unchanged, &audits))
	if total != 1 || unchanged != 1 || audits != 2 {
		t.Fatalf("expected only the untouched historical envelope plus two lifecycle audits, got envelopes=%d unchanged=%d audits=%d", total, unchanged, audits)
	}
	h.clock.Add(2 * time.Minute)
	_, err = h.s.Sweep(h.ctx, 100, "")
	must(t, err)
	if current := h.get(t, created.ID); current.DesiredState != "exiting" || current.Reason != "consent_expired" || len(current.Warnings) != 0 {
		t.Fatalf("expiry no longer starts documented exit: %+v", current)
	}
}

func TestOwnerAuthorizationWarningAndLifecycleAuditTrace(t *testing.T) {
	h := newFixture(t)
	cfg := h.cfg
	cfg.Policy.RenewalNoticeSeconds = 120
	var err error
	h.s, err = contribution.New(h.repo, h.policy, h.bridge, cfg)
	must(t, err)
	request := h.request(t, "one") // Custody is authorized for two hours.
	request.Conditions.Until = h.clock.Now().Add(3 * time.Hour)
	const trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	created, err := h.s.Create(contribution.WithTraceparent(h.ctx, trace), user, "create", request)
	must(t, err)
	h.run(t)
	h.clock.Add(119 * time.Minute)
	active := h.get(t, created.ID)
	if !slices.Equal(active.Warnings, []string{"authorization_expiring_soon"}) {
		t.Fatalf("owner warning did not track custody expiry: %v", active.Warnings)
	}
	retained := ""
	must(t, h.admin.QueryRow(`SELECT data#>>'{transition,traceparent}' FROM contribution.audit
		WHERE audit_target=$1 AND audit_action='contribution.observed.v1'`, created.ID).Scan(&retained))
	if retained != trace {
		t.Fatal("lifecycle audit lost the original trace")
	}
}
