package contribution_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	contribution "github.com/StuHelper/stuhelper-storage-contribution"
	"github.com/StuHelper/stuhelper-storage-contribution/httpapi"
)

type policyTestAuth func(*http.Request) (contribution.Principal, error)

func (fn policyTestAuth) Authenticate(r *http.Request) (contribution.Principal, error) { return fn(r) }

func TestContributionAdminPolicyAuthorizationAndRevision(t *testing.T) {
	h := newFixture(t)
	const endpoint = "/api/v1/storage-contributions/admin/policy"
	mux, err := httpapi.New(h.s, policyTestAuth(func(r *http.Request) (contribution.Principal, error) {
		switch r.Header.Get("X-Test-Actor") {
		case "operator":
			return operator, nil
		case "owner":
			return user, nil
		default:
			return contribution.Principal{}, contribution.ErrDenied
		}
	}))
	must(t, err)
	call := func(method, actor, key string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, endpoint, bytes.NewReader(body))
		req.Header.Set("X-Test-Actor", actor)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	for actor, want := range map[string]int{"": 401, "owner": 403, "operator": 200} {
		if w := call(http.MethodGet, actor, "", nil); w.Code != want {
			t.Fatalf("actor %q: status %d, want %d", actor, w.Code, want)
		}
	}
	view := contribution.AdminPolicy{}
	must(t, json.Unmarshal(call(http.MethodGet, "operator", "", nil).Body.Bytes(), &view))
	if view.Current.Revision != 0 || view.Current.Settings.MaxBytes != h.cfg.Policy.MaxBytes || len(view.RegisteredAdapters) != 1 || view.RegisteredAdapters[0] != "fixture" {
		t.Fatalf("invalid seeded policy: %+v", view)
	}
	input := contribution.PolicyUpdate{ExpectedRevision: 0, Settings: view.Current.Settings}
	input.Settings.MaxPerOwner = 1
	body, err := json.Marshal(input)
	must(t, err)
	withReason := append(append([]byte{}, body[:len(body)-1]...), []byte(`,"reason":"manual"}`)...)
	if w := call(http.MethodPut, "operator", "policy-ignored", withReason); w.Code != http.StatusBadRequest {
		t.Fatalf("removed reason returned %d", w.Code)
	}
	var outcomes [2]int
	var group sync.WaitGroup
	for idx, key := range []string{"policy-one", "policy-two"} {
		group.Go(func() {
			outcomes[idx] = call(http.MethodPut, "operator", key, body).Code
		})
	}
	group.Wait()
	winner := "policy-one"
	if outcomes[0] == 409 && outcomes[1] == 200 {
		winner = "policy-two"
	} else if outcomes != [2]int{200, 409} {
		t.Fatalf("concurrent outcomes %v", outcomes)
	}
	if w := call(http.MethodPut, "operator", winner, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"revision":1`) {
		t.Fatalf("exact replay status %d and body %s", w.Code, w.Body.String())
	}
	invalid := input
	invalid.ExpectedRevision = 1
	invalid.Settings.Adapters = []string{"unregistered"}
	bad, err := json.Marshal(invalid)
	must(t, err)
	if w := call(http.MethodPut, "operator", "unregistered-adapter", bad); w.Code != 400 {
		t.Fatalf("unregistered adapter status %d", w.Code)
	}
	h.policy.deny("contributions.policy.manage", true)
	if w := call(http.MethodPut, "operator", winner, body); w.Code != 403 {
		t.Fatalf("permission must be rechecked on replay, status %d", w.Code)
	}
	var count int
	must(t, h.db.QueryRow("SELECT count(*) FROM contribution.audit WHERE audit_action='contribution.policy_updated.v1' AND audit_target='contribution-policy' AND result='success'").Scan(&count))
	if count != 1 {
		t.Fatalf("want one automatic audit entry, got %d", count)
	}
	if _, err := h.db.Exec("UPDATE contribution.policy_revisions SET revision=2"); err == nil {
		t.Fatal("runtime must not update history")
	}
	if _, err := h.db.Exec("SELECT * FROM billing.private"); err == nil {
		t.Fatal("runtime must not read another module")
	}
}

func TestContributionAdminPolicyPersistsAcrossServicesWithoutRewritingCommitments(t *testing.T) {
	h := newFixture(t)
	request := h.request(t, "one")
	old, err := h.s.Create(h.ctx, user, "existing", request)
	must(t, err)
	h.run(t)
	active := h.get(t, old.ID)
	current, err := h.s.GetAdminPolicy(h.ctx, operator)
	must(t, err)
	next := current.Current.Settings
	next.ExitTargetSeconds = 120
	next.MaxBytes = request.Conditions.LimitBytes - 1
	published, err := h.s.SetAdminPolicy(h.ctx, operator, "lower-limits", contribution.PolicyUpdate{Settings: next})
	must(t, err)
	if published.Revision != 1 {
		t.Fatal("policy revision did not advance")
	}
	other, err := contribution.New(h.repo, h.policy, h.bridge, h.cfg)
	must(t, err)
	got, err := other.GetAdminPolicy(h.ctx, operator)
	must(t, err)
	if got.Current.Revision != 1 || got.Current.Settings.MaxBytes != next.MaxBytes {
		t.Fatalf("new service did not load persisted settings: %+v", got)
	}
	replay, err := other.Create(h.ctx, user, "existing", request)
	must(t, err)
	if replay.ID != old.ID || replay.Conditions != old.Conditions {
		t.Fatalf("policy rewrote the existing receipt: %+v", replay)
	}
	newRequest := h.request(t, "two")
	if _, err := other.Create(h.ctx, user, "new-with-old-size", newRequest); !errors.Is(err, contribution.ErrInput) {
		t.Fatalf("new policy ceiling was bypassed: %v", err)
	}
	exit, err := other.Command(h.ctx, user, active.ID, "exit-existing", contribution.CommandRequest{Revision: active.Revision, Action: "exit"})
	must(t, err)
	if exit.ExitTargetAt == nil || !exit.ExitTargetAt.Equal(h.clock.Now().Add(120*time.Second)) {
		t.Fatalf("new exit did not get the published target: %v", exit.ExitTargetAt)
	}
	next.ExitTargetSeconds = 300
	_, err = other.SetAdminPolicy(h.ctx, operator, "extend-goal", contribution.PolicyUpdate{ExpectedRevision: 1, Settings: next})
	must(t, err)
	if stillExiting := h.get(t, old.ID); stillExiting.ExitTargetAt == nil || !stillExiting.ExitTargetAt.Equal(*exit.ExitTargetAt) {
		t.Fatal("configuration changed an already recorded exit date")
	}
}
