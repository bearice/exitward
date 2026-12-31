package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/store"
)

// Dynamic host inventory (Issue #13): every host, whether seeded from
// static_hosts or observed, is managed in the database. Profile edits,
// creation and binding changes run through Apply (mode_admin, idempotency,
// state_version CAS, protected-host two-step confirmation, immutable audit).

const maxBindingsPerKind = 256

var hostIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// bindingPlan is the normalized set of operator-managed bindings to write.
// A nil slice leaves that kind untouched.
type bindingPlan struct {
	hostID     string
	ips        *[]string
	macs       *[]string
	cidrs      *[]string
	touchAfter bool
}

func validDisplayName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxDisplayNameLen || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", invalidf("display_name must be 1-%d printable characters", maxDisplayNameLen)
	}
	return name, nil
}

func normalizeIPs(raw []string) ([]string, error) {
	if len(raw) > maxBindingsPerKind {
		return nil, invalidf("at most %d ips", maxBindingsPerKind)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		addr, ok := domain.CanonicalIP(strings.TrimSpace(r))
		if !ok {
			return nil, invalidf("invalid ip %q", r)
		}
		s := addr.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeMACs(raw []string) ([]string, error) {
	if len(raw) > maxBindingsPerKind {
		return nil, invalidf("at most %d macs", maxBindingsPerKind)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		m, ok := domain.NormalizeUnicastMAC(strings.TrimSpace(r))
		if !ok {
			return nil, invalidf("invalid mac %q: want a 48-bit unicast, non-zero MAC", r)
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeCIDRs(raw []string) ([]string, error) {
	if len(raw) > maxBindingsPerKind {
		return nil, invalidf("at most %d cidrs", maxBindingsPerKind)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		p, err := store.NormalizeCIDR(r)
		if err != nil {
			return nil, invalidf("%v", err)
		}
		s := p.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	store.SortCIDRs(out)
	return out, nil
}

func normalizeOptional(raw *[]string, fn func([]string) ([]string, error)) (*[]string, error) {
	if raw == nil {
		return nil, nil
	}
	out, err := fn(*raw)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// checkBindingConflicts rejects IPs / MACs / CIDRs that another host owns.
// Provisional unknown-* address holders are taken over (never a conflict).
// A CIDR conflicts with any other host's prefix it overlaps (equal or nested).
func checkBindingConflicts(ctx context.Context, tx store.PolicyTx, networkID, hostID string, hosts []store.HostRecord, ips, macs, cidrs []string) error {
	if len(ips) > 0 || len(macs) > 0 {
		open, err := tx.ListOpenBindings(ctx, networkID, ips, macs)
		if err != nil {
			return err
		}
		wantIP := map[string]bool{}
		for _, ip := range ips {
			wantIP[ip] = true
		}
		wantMAC := map[string]bool{}
		for _, m := range macs {
			wantMAC[m] = true
		}
		for _, b := range open {
			if b.HostID == hostID || strings.HasPrefix(b.HostID, config.UnknownHostPrefix) {
				continue
			}
			if wantIP[b.IP] {
				return fmt.Errorf("%w: ip %s is bound to host %s (merge or release it first)", store.ErrBindingConflict, b.IP, b.HostID)
			}
			if b.MAC != "" && wantMAC[b.MAC] {
				return fmt.Errorf("%w: mac %s is active on host %s (merge or release it first)", store.ErrBindingConflict, b.MAC, b.HostID)
			}
		}
	}
	if len(macs) > 0 {
		aliases, err := tx.ListMACAliases(ctx, networkID)
		if err != nil {
			return err
		}
		owner := map[string]string{}
		for _, a := range aliases {
			owner[a.MAC] = a.HostID
		}
		ids := map[string]bool{}
		for _, h := range hosts {
			ids[h.ID] = true
		}
		for _, m := range macs {
			if o, ok := owner[m]; ok && o != hostID {
				return fmt.Errorf("%w: mac %s is owned by host %s", store.ErrBindingConflict, m, o)
			}
			if auto := config.MACHostPrefix + strings.ReplaceAll(m, ":", ""); auto != hostID && ids[auto] {
				return fmt.Errorf("%w: mac %s belongs to observed host %s (merge it into %s instead)", store.ErrBindingConflict, m, auto, hostID)
			}
		}
	}
	if len(cidrs) > 0 {
		existing, err := tx.ListCIDRBindings(ctx, networkID)
		if err != nil {
			return err
		}
		for _, c := range cidrs {
			p, _ := store.NormalizeCIDR(c)
			for _, b := range existing {
				if b.HostID == hostID {
					continue
				}
				q, err := store.NormalizeCIDR(b.CIDR)
				if err != nil {
					continue
				}
				if p.Overlaps(q) {
					return fmt.Errorf("%w: cidr %s overlaps %s owned by host %s", store.ErrBindingConflict, c, b.CIDR, b.HostID)
				}
			}
		}
	}
	return nil
}

func hostMACAliases(aliases []store.HostMACAlias, hostID string) []string {
	out := []string{}
	for _, a := range aliases {
		if a.HostID == hostID && a.Source != store.BindingSourceMerge {
			out = append(out, a.MAC)
		}
	}
	sort.Strings(out)
	return out
}

func hostCIDRs(bs []store.HostCIDRBinding, hostID string) []string {
	out := []string{}
	for _, b := range bs {
		if b.HostID == hostID {
			out = append(out, b.CIDR)
		}
	}
	store.SortCIDRs(out)
	return out
}

// planUpdateHost validates a rename / re-role / (un)protect / notes edit of
// any host. Editing a currently protected host always requires two-step
// confirmation; protecting a host does too (its effective policy changes).
func planUpdateHost(req Request, pl *plan, now time.Time) error {
	ps := req.Profile
	if ps == nil || strings.TrimSpace(ps.HostID) == "" {
		return invalidf("profile.host_id is required")
	}
	cur, ok := pl.before.host(strings.TrimSpace(ps.HostID))
	if !ok {
		return fmt.Errorf("%w: host %s", store.ErrNotFound, ps.HostID)
	}
	// Optimistic precondition: refuse edits based on a stale host snapshot.
	if ps.ExpectedUpdatedAt != nil && !ps.ExpectedUpdatedAt.Equal(cur.UpdatedAt) {
		return fmt.Errorf("%w: host %s was updated at %s", ErrHostChanged, cur.ID, cur.UpdatedAt.UTC().Format(time.RFC3339Nano))
	}
	next := cur
	if ps.DisplayName != nil {
		name, err := validDisplayName(*ps.DisplayName)
		if err != nil {
			return err
		}
		next.DisplayName = name
	}
	if ps.Role != "" {
		if !validRoles[ps.Role] {
			return invalidf("unknown role %q", ps.Role)
		}
		next.Role = ps.Role
	}
	if ps.Protected != nil {
		next.Protected = *ps.Protected
	}
	if ps.Notes != nil {
		notes := strings.TrimSpace(*ps.Notes)
		if len(notes) > maxNotesLen {
			return invalidf("notes exceed %d bytes", maxNotesLen)
		}
		next.Notes = notes
	}
	if cur.Protected {
		pl.forceProtected = append(pl.forceProtected, cur.ID)
	}
	next.UpdatedAt = now
	pl.profile = &next
	pl.after = pl.after.withHost(next)
	pl.hostScoped = cur.ID
	pl.auditAct, pl.targetRef = OpUpdateHost, "host:"+cur.ID
	pl.oldValue = map[string]any{"display_name": cur.DisplayName, "role": cur.Role, "protected": cur.Protected, "notes": cur.Notes}
	pl.newValue = map[string]any{"display_name": next.DisplayName, "role": next.Role, "protected": next.Protected, "notes": next.Notes}
	pl.summary = fmt.Sprintf("update host %s (%q, role %s, protected %t)", cur.ID, next.DisplayName, next.Role, next.Protected)
	return nil
}

// planCreateHost validates an operator-created host and its initial bindings.
func planCreateHost(ctx context.Context, tx store.PolicyTx, req Request, pl *plan, now time.Time) error {
	cs := req.Create
	if cs == nil {
		return invalidf("create is required")
	}
	id := strings.TrimSpace(cs.HostID)
	if !hostIDRe.MatchString(id) {
		return invalidf("host_id must match %s", hostIDRe.String())
	}
	if lower := strings.ToLower(id); strings.HasPrefix(lower, config.UnknownHostPrefix) || strings.HasPrefix(lower, config.MACHostPrefix) {
		return invalidf("host_id %q uses a reserved prefix (%s / %s)", id, config.UnknownHostPrefix, config.MACHostPrefix)
	}
	if config.IsK8sWorkloadHostID(id) {
		return invalidf("host_id %q has the reserved Kubernetes workload host id form (k8s-<slug>-<12 hex>)", id)
	}
	if _, exists := pl.before.host(id); exists {
		return fmt.Errorf("%w: %s", store.ErrHostExists, id)
	}
	rec := store.HostRecord{ID: id, NetworkID: req.NetworkID, Role: "unknown", Mode: "observe", AgentAutonomy: "suggest_only",
		Protected: cs.Protected, NameSource: "operator", CreatedAt: now, UpdatedAt: now}
	name := cs.DisplayName
	if strings.TrimSpace(name) == "" {
		name = id
	}
	var err error
	if rec.DisplayName, err = validDisplayName(name); err != nil {
		return err
	}
	if cs.Role != "" {
		if !validRoles[cs.Role] {
			return invalidf("unknown role %q", cs.Role)
		}
		rec.Role = cs.Role
	}
	if cs.Mode != "" {
		if !validModes[cs.Mode] {
			return invalidf("mode must be observe, warn, or enforce_whitelist")
		}
		rec.Mode = cs.Mode
	}
	if cs.AgentAutonomy != "" {
		if !validAutonomy[cs.AgentAutonomy] {
			return invalidf("agent_autonomy must be none, suggest_only, or auto_low_risk")
		}
		rec.AgentAutonomy = cs.AgentAutonomy
	}
	if !validL7Inspect[cs.L7Inspect] {
		return invalidf("l7_inspect must be empty (inherit gateway default), none, or tls_sni")
	}
	rec.L7Inspect = cs.L7Inspect
	rec.Notes = strings.TrimSpace(cs.Notes)
	if len(rec.Notes) > maxNotesLen {
		return invalidf("notes exceed %d bytes", maxNotesLen)
	}
	hc := hostctx.Context{}
	if cs.Context != nil {
		hc = *cs.Context
		if err := hostctx.Normalize(&hc); err != nil {
			return err
		}
	}
	rec.Context = json.RawMessage(hostctx.Canonical(&hc))
	ips, err := normalizeIPs(cs.IPs)
	if err != nil {
		return err
	}
	macs, err := normalizeMACs(cs.MACs)
	if err != nil {
		return err
	}
	cidrs, err := normalizeCIDRs(cs.CIDRs)
	if err != nil {
		return err
	}
	if err := checkBindingConflicts(ctx, tx, req.NetworkID, id, pl.before.hosts, ips, macs, cidrs); err != nil {
		return err
	}
	pl.create = &rec
	pl.bindings = &bindingPlan{hostID: id, ips: &ips, macs: &macs, cidrs: &cidrs}
	pl.after = state{hosts: append(append([]store.HostRecord(nil), pl.after.hosts...), rec), rules: pl.after.rules}
	pl.hostScoped = id
	pl.auditAct, pl.targetRef = OpCreateHost, "host:"+id
	pl.newValue = map[string]any{"host": rec, "ips": ips, "macs": macs, "cidrs": cidrs}
	pl.summary = fmt.Sprintf("create host %s (%q, role %s, mode %s, protected %t; %d ip(s), %d mac(s), %d cidr(s))",
		id, rec.DisplayName, rec.Role, rec.Mode, rec.Protected, len(ips), len(macs), len(cidrs))
	return nil
}

// planSetHostBindings validates a replacement of a host's operator-managed
// IPs / MACs / CIDRs. Bindings are attribution metadata: the effective egress
// policy (and so state_version / revisions) never changes, but a protected
// host still requires two-step confirmation.
func planSetHostBindings(ctx context.Context, tx store.PolicyTx, req Request, pl *plan) error {
	bs := req.Bindings
	if bs == nil || strings.TrimSpace(bs.HostID) == "" {
		return invalidf("bindings.host_id is required")
	}
	cur, ok := pl.before.host(strings.TrimSpace(bs.HostID))
	if !ok {
		return fmt.Errorf("%w: host %s", store.ErrNotFound, bs.HostID)
	}
	if bs.ExpectedUpdatedAt != nil && !bs.ExpectedUpdatedAt.Equal(cur.UpdatedAt) {
		return fmt.Errorf("%w: host %s was updated at %s", ErrHostChanged, cur.ID, cur.UpdatedAt.UTC().Format(time.RFC3339Nano))
	}
	if bs.IPs == nil && bs.MACs == nil && bs.CIDRs == nil {
		return invalidf("at least one of ips, macs or cidrs is required")
	}
	ips, err := normalizeOptional(bs.IPs, normalizeIPs)
	if err != nil {
		return err
	}
	macs, err := normalizeOptional(bs.MACs, normalizeMACs)
	if err != nil {
		return err
	}
	cidrs, err := normalizeOptional(bs.CIDRs, normalizeCIDRs)
	if err != nil {
		return err
	}
	deref := func(p *[]string) []string {
		if p == nil {
			return nil
		}
		return *p
	}
	if err := checkBindingConflicts(ctx, tx, req.NetworkID, cur.ID, pl.before.hosts, deref(ips), deref(macs), deref(cidrs)); err != nil {
		return err
	}
	oldV, newV := map[string]any{}, map[string]any{}
	var parts []string
	if ips != nil {
		curIPs, err := tx.ListHostStaticIPs(ctx, req.NetworkID, cur.ID)
		if err != nil {
			return err
		}
		if curIPs == nil {
			curIPs = []string{}
		}
		oldV["ips"], newV["ips"] = curIPs, *ips
		parts = append(parts, fmt.Sprintf("%d ip(s)", len(*ips)))
	}
	if macs != nil {
		aliases, err := tx.ListMACAliases(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		oldV["macs"], newV["macs"] = hostMACAliases(aliases, cur.ID), *macs
		parts = append(parts, fmt.Sprintf("%d mac(s)", len(*macs)))
	}
	if cidrs != nil {
		bsx, err := tx.ListCIDRBindings(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		oldV["cidrs"], newV["cidrs"] = hostCIDRs(bsx, cur.ID), *cidrs
		parts = append(parts, fmt.Sprintf("%d cidr(s)", len(*cidrs)))
	}
	if cur.Protected {
		pl.forceProtected = append(pl.forceProtected, cur.ID)
	}
	pl.bindings = &bindingPlan{hostID: cur.ID, ips: ips, macs: macs, cidrs: cidrs, touchAfter: true}
	pl.hostScoped = cur.ID
	pl.auditAct, pl.targetRef = OpSetHostBindings, "host:"+cur.ID
	pl.oldValue, pl.newValue = oldV, newV
	pl.summary = fmt.Sprintf("set bindings of host %s: %s", cur.ID, strings.Join(parts, ", "))
	return nil
}

// applyBindings writes a binding plan inside the policy transaction.
func applyBindings(ctx context.Context, tx store.PolicyTx, networkID string, b *bindingPlan, by string, now time.Time) error {
	if b.ips != nil {
		if err := tx.ReplaceHostStaticIPs(ctx, networkID, b.hostID, *b.ips, now); err != nil {
			return err
		}
	}
	if b.macs != nil {
		if err := tx.ReplaceHostMACs(ctx, networkID, b.hostID, *b.macs, now); err != nil {
			return err
		}
	}
	if b.cidrs != nil {
		if err := tx.ReplaceHostCIDRs(ctx, networkID, b.hostID, *b.cidrs, by, now); err != nil {
			return err
		}
	}
	if b.touchAfter {
		return tx.TouchHost(ctx, networkID, b.hostID, now)
	}
	return nil
}
