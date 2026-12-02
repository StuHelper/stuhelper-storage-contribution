package contribution_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	storage "github.com/StuHelper/stuhelper-storage"
	contribution "github.com/StuHelper/stuhelper-storage-contribution"
	"github.com/StuHelper/stuhelper-storage-contribution/httpapi"
	cp "github.com/StuHelper/stuhelper-storage-contribution/postgres"
	"github.com/StuHelper/stuhelper-storage-contribution/sdk"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDisplayLabelPrivacyAndExitInitialBaseline(t *testing.T) {
	h := newFixture(t)
	qOne := h.request(t, "one")
	qTwo := h.request(t, "two")

	// Reject >32 Unicode characters on Create.
	tooLong := strings.Repeat("北", 33)
	badReq := qOne
	badReq.DisplayLabel = &tooLong
	if _, err := h.s.Create(h.ctx, user, "too-long", badReq); !errors.Is(err, contribution.ErrInput) {
		t.Fatalf("expected ErrInput for >32 char display_label, got %v", err)
	}

	// Control characters and surrounding spaces are stripped; 32 Unicode chars accepted.
	rawLabel := " \x00科研组\n北航网盘-A\t\x1f "
	qOne.DisplayLabel = &rawLabel
	created, err := h.s.Create(h.ctx, user, "create-one", qOne)
	must(t, err)
	const expectedLabel = "科研组北航网盘-A"
	if created.DisplayLabel != expectedLabel {
		t.Fatalf("expected sanitized display_label %q, got %q", expectedLabel, created.DisplayLabel)
	}

	// Owner Get & List return display_label.
	got := h.get(t, created.ID)
	if got.DisplayLabel != expectedLabel {
		t.Fatalf("expected owner Get display_label %q, got %q", expectedLabel, got.DisplayLabel)
	}
	listed, err := h.s.List(h.ctx, user, 20, "")
	must(t, err)
	if len(listed.Items) != 1 || listed.Items[0].DisplayLabel != expectedLabel {
		t.Fatalf("expected owner List display_label, got %+v", listed.Items)
	}

	// Reject display_label on non-configure actions (e.g. pause).
	otherLabel := "不应生效"
	if _, err := h.s.Command(h.ctx, user, created.ID, "bad-pause-label", contribution.CommandRequest{
		Revision: created.Revision, Action: "pause", DisplayLabel: &otherLabel,
	}); !errors.Is(err, contribution.ErrInput) {
		t.Fatalf("expected ErrInput for display_label on pause, got %v", err)
	}

	// Admin Operations, Admin RetryOperation, Statistics and Outbox MUST strip display_label!
	h.bridge.fail = true
	for range 3 {
		_ = h.s.RunOne(h.ctx, "worker")
		h.clock.Add(10 * time.Second)
	}
	ops, err := h.s.Operations(h.ctx, operator, 20, "")
	must(t, err)
	opsJSON, err := json.Marshal(ops)
	must(t, err)
	if bytes.Contains(opsJSON, []byte(expectedLabel)) || bytes.Contains(opsJSON, []byte("display_label")) {
		t.Fatalf("display_label leaked in Operations: %s", string(opsJSON))
	}

	retried, err := h.s.RetryOperation(h.ctx, operator, created.ID, "admin-retry", contribution.RetryRequest{Revision: h.get(t, created.ID).Revision})
	must(t, err)
	retriedJSON, err := json.Marshal(retried)
	must(t, err)
	if retried.DisplayLabel != "" || bytes.Contains(retriedJSON, []byte(expectedLabel)) || bytes.Contains(retriedJSON, []byte("display_label")) {
		t.Fatalf("display_label leaked in RetryOperation: %s", string(retriedJSON))
	}

	events, err := h.repo.PendingEvents(h.ctx, 100)
	must(t, err)
	eventsJSON, err := json.Marshal(events)
	must(t, err)
	if bytes.Contains(eventsJSON, []byte(expectedLabel)) || bytes.Contains(eventsJSON, []byte("display_label")) {
		t.Fatalf("display_label leaked in outbox events: %s", string(eventsJSON))
	}

	// Activate, update label via HTTP SDK configure (and preserve when omitted), then verify exit initial baseline.
	h.bridge.fail = false
	h.run(t)
	active := h.get(t, created.ID)
	if active.DisplayLabel != expectedLabel {
		t.Fatalf("expected label preserved across worker run, got %q", active.DisplayLabel)
	}

	handler, err := httpapi.New(h.s, fixtureAuth{})
	must(t, err)
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client, err := sdk.NewClientWithResponses(srv.URL, sdk.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer fixture")
		return nil
	}))
	must(t, err)

	updatedLabel := strings.Repeat("北", 32)
	paddedLabel := "　" + updatedLabel + "\t "
	condSDK := sdk.Conditions{LimitBytes: active.Conditions.LimitBytes, PersonalReserve: active.Conditions.PersonalReserve, Until: active.Conditions.Until}
	cfgResp, err := client.CommandContributionWithResponse(h.ctx, active.ID, &sdk.CommandContributionParams{IdempotencyKey: "cfg-label"}, sdk.CommandRequest{
		Revision: active.Revision, Action: sdk.Configure, DisplayLabel: &paddedLabel,
	})
	must(t, err)
	if cfgResp.JSON202 == nil || cfgResp.JSON202.DisplayLabel == nil || *cfgResp.JSON202.DisplayLabel != updatedLabel || cfgResp.JSON202.Conditions != condSDK {
		t.Fatalf("expected updated display_label in 202 response, got %d %s", cfgResp.StatusCode(), string(cfgResp.Body))
	}

	// Configure without display_label preserves existing label.
	active = h.get(t, active.ID)
	condSDK.PersonalReserve = 120
	preserveResp, err := client.CommandContributionWithResponse(h.ctx, active.ID, &sdk.CommandContributionParams{IdempotencyKey: "cfg-preserve"}, sdk.CommandRequest{
		Revision: active.Revision, Action: sdk.Configure, Conditions: &condSDK,
	})
	must(t, err)
	if preserveResp.JSON202 == nil || preserveResp.JSON202.DisplayLabel == nil || *preserveResp.JSON202.DisplayLabel != updatedLabel {
		t.Fatalf("expected omitted display_label to preserve %q, got %s", updatedLabel, string(preserveResp.Body))
	}
	h.run(t)

	active = h.get(t, active.ID)
	empty := ""
	clearNote := sdk.CommandRequest{Revision: active.Revision, Action: sdk.Configure, DisplayLabel: &empty}
	clearKey := &sdk.CommandContributionParams{IdempotencyKey: "cfg-clear"}
	for range 2 {
		resp, err := client.CommandContributionWithResponse(h.ctx, active.ID, clearKey, clearNote)
		must(t, err)
		if resp.JSON202 == nil || resp.JSON202.DisplayLabel != nil || resp.JSON202.Conditions != condSDK || resp.JSON202.Revision != active.Revision+1 {
			t.Fatal("clear and replay must preserve conditions and advance only one revision", resp.StatusCode())
		}
	}
	if got := h.get(t, active.ID); got.DisplayLabel != "" {
		t.Fatal("clear did not persist")
	}

	// Ingest 24 bytes onto "one", sync observation, then exit and verify exit_initial_replicas & exit_initial_used_bytes stay pinned through cleanup!
	payload := strings.Repeat("p", 24)
	sum := sha256.Sum256([]byte(payload))
	obj, err := h.store.Create(h.ctx, system, "exit-baseline-obj", storage.CreateRequest{
		Size: 24, SHA256: hex.EncodeToString(sum[:]),
		Protection: storage.Protection{Class: "public", Scope: "school", Public: true},
	})
	must(t, err)
	_, err = h.store.Ingest(h.ctx, system, obj.ID, "write-baseline", strings.NewReader(payload))
	must(t, err)

	// Trigger exit even before polling the new replica: initial baseline captures 0 from stale observation, then upgrades to 1 replica / 24 bytes on draining sync!
	active = h.get(t, active.ID)
	exiting := h.command(t, active, "exit")
	if exiting.ExitInitialReplicas == nil || exiting.ExitInitialUsedBytes == nil {
		t.Fatalf("expected immediate exit baseline snapshot on exit command, got %+v", exiting)
	}
	h.run(t)
	exiting = h.get(t, active.ID)
	if exiting.State != "exiting" || exiting.ExitInitialReplicas == nil || *exiting.ExitInitialReplicas != 1 || exiting.ExitInitialUsedBytes == nil || *exiting.ExitInitialUsedBytes != 24 {
		t.Fatalf("expected authoritative draining baseline (1 replica, 24 bytes), got %+v", exiting)
	}

	// Delete object so remaining_replicas and used_bytes drop to 0 -> exited still retains initial baseline (1, 24) for 100% completion display!
	_, err = h.store.Delete(h.ctx, system, obj.ID, "delete-baseline", obj.Revision)
	must(t, err)
	_, err = h.store.RunOne(h.ctx, "storage-worker")
	must(t, err)
	h.clock.Add(time.Minute)
	h.run(t)
	done := h.get(t, active.ID)
	if done.State != "exited" || done.Observation.RemainingReplicas != 0 || done.Observation.UsedBytes != 0 || done.ExitInitialReplicas == nil || *done.ExitInitialReplicas != 1 || done.ExitInitialUsedBytes == nil || *done.ExitInitialUsedBytes != 24 {
		t.Fatalf("expected exited record to retain initial baseline (1, 24), got %+v", done)
	}

	// Also verify exiting BEFORE any Observation exists backfills baseline on first draining sync.
	two, err := h.s.Create(h.ctx, user, "create-two", qTwo)
	must(t, err)
	two = h.command(t, two, "exit")
	if two.ExitInitialReplicas != nil || two.ExitInitialUsedBytes != nil {
		t.Fatalf("expected nil baseline prior to first observation, got %+v", two)
	}
	h.run(t)
	twoDone := h.get(t, two.ID)
	if twoDone.State != "exited" || twoDone.ExitInitialReplicas == nil || *twoDone.ExitInitialReplicas != 0 || twoDone.ExitInitialUsedBytes == nil || *twoDone.ExitInitialUsedBytes != 0 {
		t.Fatalf("expected backfilled zero baseline on unobserved exit, got %+v", twoDone)
	}
}

func TestPrivateLabelEditPreservesActiveCapacityAndStorageJob(t *testing.T) {
	h := newFixture(t)
	created, err := h.s.Create(h.ctx, user, "create", h.request(t, "one"))
	must(t, err)
	h.run(t)
	active := h.get(t, created.ID)
	previousStats, err := h.s.Statistics(h.ctx)
	must(t, err)
	if active.State != "active" || previousStats.AvailableBytes == 0 {
		t.Fatalf("expected a currently usable contribution, got %+v stats=%+v", active, previousStats)
	}
	loadJob := func() (job contribution.Job) {
		t.Helper()
		must(t, h.repo.Transaction(h.ctx, func(tx contribution.Transaction) error {
			var err error
			job, err = tx.Job(active.ID)
			return err
		}))
		return job
	}
	loadAuditCount := func() (count int) {
		t.Helper()
		must(t, h.admin.QueryRow(`SELECT count(*) FROM contribution.audit WHERE audit_target=$1`, active.ID).Scan(&count))
		return count
	}
	oldJob := loadJob()
	oldAudits := loadAuditCount()
	note := "optional private name"
	command := contribution.CommandRequest{Revision: active.Revision, Action: "configure", DisplayLabel: &note}
	for range 2 {
		updated, err := h.s.Command(h.ctx, user, active.ID, "name edit", command)
		must(t, err)
		if updated.State != "active" || updated.Revision != active.Revision+1 || updated.ControlRevision != active.ControlRevision || updated.AppliedRevision != active.AppliedRevision || updated.DisplayLabel != note {
			t.Fatalf("expected only the note and edit revision to change, got %+v", updated)
		}
	}
	if got := loadJob(); got != oldJob {
		t.Fatalf("note changed storage job: %+v -> %+v", oldJob, got)
	}
	if got := loadAuditCount(); got != oldAudits {
		t.Fatalf("note created a storage control audit: %d -> %d", oldAudits, got)
	}
	h.clock.Add(6 * time.Second) // Read aggregate again after its cache expires.
	stats, err := h.s.Statistics(h.ctx)
	must(t, err)
	if stats.AvailableBytes != previousStats.AvailableBytes {
		t.Fatalf("note changed public availability: %d -> %d", previousStats.AvailableBytes, stats.AvailableBytes)
	}
	if _, err := h.s.Command(h.ctx, user, active.ID, "stale edit", command); !errors.Is(err, contribution.ErrConflict) {
		t.Fatalf("a stale optimistic edit revision must conflict, got %v", err)
	}
}

type heldContributionApply struct {
	contribution.Store
	arrived chan struct{}
	release chan struct{}
}

func (s heldContributionApply) ApplyContribution(ctx context.Context, p contribution.Principal, id string, control storage.ContributionControl) (storage.ContributionSnapshot, error) {
	close(s.arrived)
	select {
	case <-s.release:
		return s.Store.ApplyContribution(ctx, p, id, control)
	case <-ctx.Done():
		return storage.ContributionSnapshot{}, ctx.Err()
	}
}

func TestPrivateLabelEditDoesNotSupersedeRunningStorageWork(t *testing.T) {
	h := newFixture(t)
	created := h.create(t, "one")
	h.run(t)
	pending := h.command(t, h.get(t, created.ID), "pause")
	store := heldContributionApply{h.bridge, make(chan struct{}), make(chan struct{})}
	worker, err := contribution.New(h.repo, h.policy, store, h.cfg)
	must(t, err)
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- worker.RunOne(ctx, "holding-worker") }()
	select {
	case <-store.arrived:
	case err := <-done:
		t.Fatalf("worker returned before applying: %v", err)
	}
	note := "private during pause"
	_, err = h.s.Command(h.ctx, user, pending.ID, "name with unchanged conditions", contribution.CommandRequest{
		Revision: pending.Revision, Action: "configure", DisplayLabel: &note, Conditions: &pending.Conditions,
	})
	must(t, err)
	close(store.release)
	must(t, <-done)
	got := h.get(t, pending.ID)
	if got.State != "paused" || got.Revision != pending.Revision+1 || got.ControlRevision != pending.ControlRevision || got.AppliedRevision != got.ControlRevision || got.DisplayLabel != note {
		t.Fatalf("concurrent private edit and reconciliation lost data: %+v", got)
	}
}

func TestControlRevisionMigrationPreservesActiveBindingAndIdempotentReplay(t *testing.T) {
	h := newFixture(t)
	request := h.request(t, "one")
	created, err := h.s.Create(h.ctx, user, "create", request)
	must(t, err)
	h.run(t)
	_, err = h.admin.Exec(`
UPDATE contribution.contributions SET data=data #- '{View,control_revision}';
UPDATE contribution.replays SET data=data #- '{Result,control_revision}';`)
	must(t, err)
	for range 2 {
		_, err = h.admin.Exec(cp.Schema)
		must(t, err)
	}
	replayed, err := h.s.Create(h.ctx, user, "create", request)
	must(t, err)
	active := h.get(t, created.ID)
	if replayed.ControlRevision != created.Revision || replayed.ID != created.ID || active.State != "active" || active.ControlRevision != active.AppliedRevision || active.ControlRevision != active.Revision {
		t.Fatalf("upgrade changed replay or active binding: replay=%+v active=%+v", replayed, active)
	}
	h.command(t, active, "pause")
	h.run(t)
	if got := h.get(t, active.ID); got.State != "paused" || got.ControlRevision != active.ControlRevision+1 || got.AppliedRevision != got.ControlRevision {
		t.Fatalf("next control did not continue at the migrated revision: %+v", got)
	}
}
