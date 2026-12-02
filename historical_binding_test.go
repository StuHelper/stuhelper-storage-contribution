package contribution_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	contribution "github.com/StuHelper/stuhelper-storage-contribution"
	contributionpg "github.com/StuHelper/stuhelper-storage-contribution/postgres"
)

func TestHistoricalAdoptionReceiptSurvivesUpgradeAndBindingWrites(t *testing.T) {
	h := newFixture(t)
	request := h.request(t, "historical")
	original, err := h.s.Create(h.ctx, user, "original", request)
	must(t, err)
	h.run(t)
	receipt := contribution.AdoptionReceipt{
		Owner: user, InstanceID: request.InstanceID, Adapter: "fixture", InstanceRevision: 1,
		ApprovalReference: "approval-fixture", Conditions: request.Conditions, Consent: request.Consent,
	}
	raw, err := json.Marshal(receipt)
	must(t, err)
	_, err = h.admin.Exec(`UPDATE contribution.contributions SET data=jsonb_set(
		data #- '{View,control_revision}', '{Adoption}', $2::jsonb) WHERE id=$1`, original.ID, string(raw))
	must(t, err)
	_, err = h.admin.Exec(contributionpg.Schema)
	must(t, err)

	cfg := h.cfg
	cfg.Policy.MaxBytes = request.Conditions.LimitBytes - 1
	h.s, err = contribution.New(h.repo, h.policy, h.bridge, cfg)
	must(t, err)
	active := h.get(t, original.ID)
	note := "personal fixture"
	_, err = h.s.Command(h.ctx, user, original.ID, "note", contribution.CommandRequest{Revision: active.Revision, Action: "configure", DisplayLabel: &note})
	must(t, err)
	h.clock.Add(cfg.RefreshInterval)
	h.run(t)
	after := h.get(t, original.ID)
	options, err := h.s.Options(h.ctx, user, 10, "")
	must(t, err)
	stored := false
	must(t, h.admin.QueryRow(`SELECT data->'Adoption'=$2::jsonb FROM contribution.contributions WHERE id=$1`, original.ID, string(raw)).Scan(&stored))
	if !stored || after.ID != original.ID || after.State != "active" || after.Conditions != request.Conditions ||
		slices.ContainsFunc(options.Items, func(c contribution.Candidate) bool { return c.ID == receipt.InstanceID }) {
		t.Fatal("historical approval or its current binding changed during migration and normal writes")
	}
	future := request.Conditions
	future.Until = future.Until.Add(time.Hour)
	_, err = h.s.Command(h.ctx, user, original.ID, "renew", contribution.CommandRequest{
		Revision: after.Revision, Action: "renew", Conditions: &future, Consent: &request.Consent,
	})
	var invalid *contribution.DetailError
	if !errors.As(err, &invalid) || invalid.DetailCode != "limit_out_of_range" {
		t.Fatalf("renewal was not rejected by the current declaration limit: %v", err)
	}
}
