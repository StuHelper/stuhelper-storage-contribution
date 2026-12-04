package contribution_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"

	contribution "github.com/StuHelper/stuhelper-storage-contribution"
	"github.com/StuHelper/stuhelper-storage-contribution/httpapi"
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

func TestContributionRenewalNoticeFollowsPublishedPolicy(t *testing.T) {
	h := newFixture(t)
	cfg := h.cfg
	cfg.Policy.RenewalNoticeSeconds = 120
	var err error
	h.s, err = contribution.New(h.repo, h.policy, h.bridge, cfg)
	must(t, err)

	const endpoint = "/api/v1/storage-contributions/admin/policy"
	mux, err := httpapi.New(h.s, policyTestAuth(func(*http.Request) (contribution.Principal, error) {
		return operator, nil
	}))
	must(t, err)
	request := func(method, path, key string, body *contribution.PolicyUpdate) *httptest.ResponseRecorder {
		var data []byte
		if body != nil {
			data, err = json.Marshal(body)
			must(t, err)
		}
		httpRequest := httptest.NewRequest(method, path, bytes.NewReader(data))
		httpRequest.Header.Set("Content-Type", "application/json")
		if key != "" {
			httpRequest.Header.Set("Idempotency-Key", key)
		}
		reply := httptest.NewRecorder()
		mux.ServeHTTP(reply, httpRequest)
		return reply
	}
	legacy := request(http.MethodGet, endpoint, "", nil)
	if legacy.Code != 200 || strings.Contains(legacy.Body.String(), "renewal_notice_seconds") {
		t.Fatalf("legacy policy response changed shape: %d %s", legacy.Code, legacy.Body.String())
	}
	response := request(http.MethodGet, endpoint+"?include=renewal_notice", "", nil)
	var policy contribution.AdminPolicy
	must(t, json.Unmarshal(response.Body.Bytes(), &policy))
	if response.Code != 200 || policy.Current.Settings.RenewalNoticeSeconds == nil ||
		*policy.Current.Settings.RenewalNoticeSeconds != 120 {
		t.Fatalf("configured notice default was not exposed: %d %s", response.Code, response.Body.String())
	}
	original := h.request(t, "one")
	original.Conditions.Until = h.clock.Now().Add(6 * time.Minute)
	item, err := h.s.Create(h.ctx, user, "create-with-old-notice", original)
	must(t, err)
	h.run(t)
	if got := h.get(t, item.ID); len(got.Warnings) != 0 {
		t.Fatalf("warning before the configured window: %v", got.Warnings)
	}

	next := policy.Current.Settings
	lead := int64(420)
	next.RenewalNoticeSeconds = &lead
	update := contribution.PolicyUpdate{Settings: next}
	saved := request(http.MethodPut, endpoint, "change-notice", &update)
	if saved.Code != 200 || !strings.Contains(saved.Body.String(), `"renewal_notice_seconds":420`) {
		t.Fatalf("publication omitted the configured window: %d %s", saved.Code, saved.Body.String())
	}
	other, err := contribution.New(h.repo, h.policy, h.bridge, cfg)
	must(t, err)
	current, err := other.Get(h.ctx, user, item.ID)
	must(t, err)
	items, err := other.List(h.ctx, user, 10, "")
	must(t, err)
	expected := []string{"consent_expiring_soon"}
	if len(items.Items) != 1 || !slices.Equal(items.Items[0].Warnings, expected) || !slices.Equal(current.Warnings, expected) {
		t.Fatalf("current window was not visible across instances: detail=%v list=%v", current.Warnings, items.Items)
	}
	replay, err := other.Create(h.ctx, user, "create-with-old-notice", original)
	must(t, err)
	if !slices.Equal(replay.Warnings, item.Warnings) || !replay.Conditions.Until.Equal(item.Conditions.Until) {
		t.Fatalf("publication rewrote the original receipt: %+v", replay)
	}
	paused, err := other.Command(h.ctx, user, item.ID, "pause-after-publication", contribution.CommandRequest{Revision: current.Revision, Action: "pause"})
	must(t, err)
	if !slices.Equal(paused.Warnings, expected) || !paused.Conditions.Until.Equal(item.Conditions.Until) {
		t.Fatalf("new operations must use the current window and original term: %+v", paused)
	}

	update.ExpectedRevision = 1
	update.Settings.RenewalNoticeSeconds = nil
	update.Settings.MaxPerOwner--
	legacy = request(http.MethodPut, endpoint, "save-with-legacy-admin", &update)
	if legacy.Code != 200 || strings.Contains(legacy.Body.String(), "renewal_notice_seconds") {
		t.Fatalf("legacy update changed response shape: %d %s", legacy.Code, legacy.Body.String())
	}
	effective, err := other.Policy(h.ctx)
	must(t, err)
	if effective.RenewalNoticeSeconds != 420 {
		t.Fatal("legacy update overwrote the current notice timing")
	}
	zero := int64(0)
	update.ExpectedRevision = 2
	update.Settings.RenewalNoticeSeconds = &zero
	if reply := request(http.MethodPut, endpoint, "invalid-notice", &update); reply.Code != 400 {
		t.Fatalf("invalid notice window was accepted: %d", reply.Code)
	}
	h.clock.Add(5 * time.Minute)
	_, err = other.Sweep(h.ctx, 100, "")
	must(t, err)
	if got := h.get(t, item.ID); got.DesiredState != "paused" {
		t.Fatal("increasing the reminder window started exit before consent expired")
	}
	h.clock.Add(2 * time.Minute)
	_, err = other.Sweep(h.ctx, 100, "")
	must(t, err)
	if got := h.get(t, item.ID); got.DesiredState != "exiting" {
		t.Fatal("worker did not start exit after real expiry")
	}
}
