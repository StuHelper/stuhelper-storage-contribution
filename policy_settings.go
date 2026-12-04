package contribution

import (
	"context"
	"errors"
	"slices"
)

const ManagePolicy = "contributions.policy.manage"
const policyTarget = "contribution-policy"

type PolicyControls struct {
	Adapters             []string `json:"adapters"`
	MinBytes             int64    `json:"min_bytes"`
	MaxBytes             int64    `json:"max_bytes"`
	MinTermSeconds       int64    `json:"min_term_seconds"`
	MaxTermSeconds       int64    `json:"max_term_seconds"`
	ExitTargetSeconds    int64    `json:"exit_target_seconds"`
	MaxPerOwner          int      `json:"max_per_owner"`
	RenewalNoticeSeconds *int64   `json:"renewal_notice_seconds,omitempty"`
}

type PolicyRevision struct {
	Revision int64          `json:"revision"`
	Settings PolicyControls `json:"settings"`
}

type PolicyUpdate struct {
	ExpectedRevision int64          `json:"expected_revision"`
	Settings         PolicyControls `json:"settings"`
}

type AdminPolicy struct {
	Current            PolicyRevision `json:"current"`
	RegisteredAdapters []string       `json:"registered_adapters"`
	MaxPerOwnerCeiling int            `json:"max_per_owner_ceiling"`
}

type PolicyWrite struct {
	PolicyRevision
	RequestKey  string
	RequestHash string
}

func controls(policy Policy) PolicyControls {
	return PolicyControls{
		Adapters: slices.Clone(policy.Adapters), MinBytes: policy.MinBytes, MaxBytes: policy.MaxBytes,
		MinTermSeconds: policy.MinTermSeconds, MaxTermSeconds: policy.MaxTermSeconds,
		ExitTargetSeconds: policy.ExitTargetSeconds, MaxPerOwner: policy.MaxPerOwner,
		RenewalNoticeSeconds: &policy.RenewalNoticeSeconds,
	}
}

func (c PolicyControls) apply(p Policy) Policy {
	p.Adapters = c.Adapters
	p.MinBytes, p.MaxBytes = c.MinBytes, c.MaxBytes
	p.MinTermSeconds, p.MaxTermSeconds = c.MinTermSeconds, c.MaxTermSeconds
	p.ExitTargetSeconds, p.MaxPerOwner = c.ExitTargetSeconds, c.MaxPerOwner
	if c.RenewalNoticeSeconds != nil {
		p.RenewalNoticeSeconds = *c.RenewalNoticeSeconds
	}
	return p
}

func (s *Service) policyOwnerCeiling() int {
	return min(s.cfg.MaxContributions, s.cfg.MaxOwnerActivations)
}

func (s *Service) currentPolicyRevision(tx Transaction) (PolicyRevision, error) {
	revision, err := tx.CurrentPolicyRevision()
	if errors.Is(err, ErrNotFound) {
		return PolicyRevision{Settings: controls(s.cfg.Policy)}, nil
	}
	return revision, err
}

func (s *Service) currentPolicy(tx Transaction) (Policy, error) {
	revision, err := s.currentPolicyRevision(tx)
	if err != nil {
		return Policy{}, err
	}
	return s.effectiveControls(revision.Settings).apply(s.cfg.Policy), nil
}

func (s *Service) effectiveControls(saved PolicyControls) PolicyControls {
	saved.Adapters = slices.DeleteFunc(slices.Clone(saved.Adapters), func(adapter string) bool {
		return !slices.Contains(s.cfg.Policy.Adapters, adapter)
	})
	saved.MaxPerOwner = min(saved.MaxPerOwner, s.policyOwnerCeiling())
	if saved.RenewalNoticeSeconds == nil {
		baseline := s.cfg.Policy.RenewalNoticeSeconds
		saved.RenewalNoticeSeconds = &baseline
	}
	return saved
}

// Policy returns the settings used for admission at the time of the request.
func (s *Service) Policy(ctx context.Context) (out Policy, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		out, err = s.currentPolicy(tx)
		return err
	})
	return out, err
}

func (s *Service) authorizePolicy(ctx context.Context, actor Principal) error {
	if !actor.Valid() || actor == s.cfg.Actor {
		return ErrDenied
	}
	if err := s.auth.Authorize(ctx, actor, ManagePolicy, Access{ID: policyTarget}); err != nil {
		if errors.Is(err, ErrDenied) {
			return ErrDenied
		}
		return ErrUnavailable
	}
	return nil
}

func (s *Service) GetAdminPolicy(ctx context.Context, actor Principal) (out AdminPolicy, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	if err = s.authorizePolicy(ctx, actor); err != nil {
		return out, err
	}
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		out.Current, err = s.currentPolicyRevision(tx)
		return err
	})
	if err != nil {
		return AdminPolicy{}, err
	}
	if err = s.authorizePolicy(ctx, actor); err != nil {
		return AdminPolicy{}, err
	}
	out.Current.Settings = s.effectiveControls(out.Current.Settings)
	out.RegisteredAdapters = slices.Clone(s.cfg.Policy.Adapters)
	out.MaxPerOwnerCeiling = s.policyOwnerCeiling()
	return out, nil
}

func (s *Service) validatePolicy(q PolicyUpdate) error {
	c := q.Settings
	if q.ExpectedRevision < 0 || q.ExpectedRevision >= maxSafeJSInt ||
		c.Adapters == nil || len(c.Adapters) > len(s.cfg.Policy.Adapters) ||
		c.MinBytes < 1 || c.MaxBytes < c.MinBytes || c.MaxBytes > 1<<46 ||
		c.MinTermSeconds < 1 || c.MaxTermSeconds < c.MinTermSeconds || c.MaxTermSeconds > 366*86400 ||
		c.ExitTargetSeconds < 1 || c.ExitTargetSeconds > 366*86400 ||
		c.MaxPerOwner < 1 || c.MaxPerOwner > s.policyOwnerCeiling() ||
		(c.RenewalNoticeSeconds != nil && (*c.RenewalNoticeSeconds < 1 || *c.RenewalNoticeSeconds > 366*86400)) {
		return ErrInput
	}
	for i, adapter := range c.Adapters {
		if !slices.Contains(s.cfg.Policy.Adapters, adapter) || slices.Contains(c.Adapters[:i], adapter) {
			return ErrInput
		}
	}
	return nil
}

func (s *Service) SetAdminPolicy(ctx context.Context, actor Principal, key string, q PolicyUpdate) (out PolicyRevision, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	if err = s.authorizePolicy(ctx, actor); err != nil {
		if errors.Is(err, ErrDenied) {
			s.recordDenied(ctx, actor, ManagePolicy, policyTarget)
		}
		return out, err
	}
	if !idempotencyKey.MatchString(key) {
		return out, ErrInput
	}
	requestKey := hash([]any{actor, ManagePolicy, key})
	requestHash := hash(q)
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		// The registry lock also orders policy publication with admissions.
		if err := tx.Lock("registry"); err != nil {
			return err
		}
		if err := s.authorizePolicy(ctx, actor); err != nil {
			return err
		}
		prior, err := tx.PolicyRevisionByRequest(requestKey)
		if err == nil {
			if prior.RequestHash != requestHash {
				return detailErr(ErrConflict, "idempotency_mismatch")
			}
			out = prior.PolicyRevision
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		if err := s.validatePolicy(q); err != nil {
			return err
		}
		current, err := s.currentPolicyRevision(tx)
		if err != nil {
			return err
		}
		if current.Revision != q.ExpectedRevision {
			return detailErr(ErrConflict, "revision_conflict")
		}
		settings := q.Settings
		if settings.RenewalNoticeSeconds == nil {
			settings.RenewalNoticeSeconds = s.effectiveControls(current.Settings).RenewalNoticeSeconds
		}
		out = PolicyRevision{Revision: current.Revision + 1, Settings: settings}
		if err = tx.AppendPolicyRevision(PolicyWrite{out, requestKey, requestHash}); err != nil {
			return err
		}
		return tx.Audit(AuditEntry{
			ID: hash([]any{policyTarget, out.Revision}), Actor: actor, Action: "contribution.policy_updated.v1",
			Target: policyTarget, Result: "success", Time: s.now(),
		})
	})
	if err != nil {
		return PolicyRevision{}, err
	}
	return out, nil
}
