package authz

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
)

type Capability string

const (
	CapRead         Capability = "read"
	CapTriage       Capability = "triage"
	CapGrantTemp    Capability = "grant_temp"
	CapPolicyAdmin  Capability = "policy_admin"
	CapOverrideDeny Capability = "override_deny"
	CapModeAdmin    Capability = "mode_admin"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
)

type Principal struct {
	TokenID      string
	Name         string
	NetworkIDs   map[string]struct{}
	Capabilities map[Capability]struct{}
	ExpiresAt    *time.Time
	Revoked      bool
}

func (p *Principal) HasCapability(c Capability) bool {
	if p == nil || p.Revoked {
		return false
	}
	_, ok := p.Capabilities[c]
	return ok
}

func (p *Principal) CanAccessNetwork(networkID string) bool {
	if p == nil || p.Revoked || strings.TrimSpace(networkID) == "" {
		return false
	}
	_, ok := p.NetworkIDs[networkID]
	return ok
}

func (p *Principal) AllowedNetworks() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.NetworkIDs))
	for id := range p.NetworkIDs {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

type AgentPrincipal struct {
	AgentID   string
	NetworkID string
	Name      string
	Role      string // "ingest_only" | "enforcer"
	Revoked   bool
}

type Authorizer struct {
	mu        sync.RWMutex
	apiTokens map[string]*Principal
	agents    map[string]*AgentPrincipal
}

func NewFromConfig(cfg *config.ServerConfig) (*Authorizer, error) {
	a := &Authorizer{
		apiTokens: make(map[string]*Principal),
		agents:    make(map[string]*AgentPrincipal),
	}
	seenAllHashes := make(map[string]string)

	for _, tc := range cfg.APITokens {
		h, err := config.ResolveTokenHash(tc.Token, tc.TokenEnv, tc.TokenSHA256)
		if err != nil {
			return nil, fmt.Errorf("api_token %q: %w", tc.ID, err)
		}
		if h == "" {
			continue
		}
		if prev, dup := seenAllHashes[h]; dup {
			return nil, fmt.Errorf("duplicate credential hash between %s and api_token:%s", prev, tc.ID)
		}
		seenAllHashes[h] = "api_token:" + tc.ID

		p := &Principal{
			TokenID:      tc.ID,
			Name:         tc.Principal,
			NetworkIDs:   make(map[string]struct{}),
			Capabilities: make(map[Capability]struct{}),
		}
		if tc.ExpiresAt != "" {
			t, err := time.Parse(time.RFC3339, tc.ExpiresAt)
			if err != nil {
				return nil, fmt.Errorf("api_token %q invalid expires_at: %w", tc.ID, err)
			}
			utc := t.UTC()
			p.ExpiresAt = &utc
		}
		for _, nid := range tc.NetworkIDs {
			nid = strings.TrimSpace(nid)
			if nid != "" {
				p.NetworkIDs[nid] = struct{}{}
			}
		}
		for _, capStr := range tc.Capabilities {
			p.Capabilities[Capability(capStr)] = struct{}{}
		}
		a.apiTokens[h] = p
	}
	for _, ac := range cfg.Agents {
		h, err := config.ResolveTokenHash(ac.Token, ac.TokenEnv, ac.TokenSHA256)
		if err != nil {
			return nil, fmt.Errorf("agent %q: %w", ac.ID, err)
		}
		if h == "" {
			continue
		}
		if prev, dup := seenAllHashes[h]; dup {
			return nil, fmt.Errorf("duplicate credential hash between %s and agent:%s", prev, ac.ID)
		}
		seenAllHashes[h] = "agent:" + ac.ID

		role := ac.Role
		if role == "" {
			role = "ingest_only"
		}
		a.agents[h] = &AgentPrincipal{
			AgentID:   ac.ID,
			NetworkID: ac.NetworkID,
			Name:      ac.Name,
			Role:      role,
		}
	}
	return a, nil
}

// EnrolledAgents returns agent ID -> network ID for every agent with a
// usable credential that is not revoked. Agents removed from the config, or
// whose token resolved to nothing, are absent.
func (a *Authorizer) EnrolledAgents() map[string]string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make(map[string]string, len(a.agents))
	for _, ag := range a.agents {
		if !ag.Revoked {
			out[ag.AgentID] = ag.NetworkID
		}
	}
	return out
}

// RevokeAgent immediately revokes an agent credential by agent ID.
func (a *Authorizer) RevokeAgent(agentID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for _, ag := range a.agents {
		if ag.AgentID == agentID {
			ag.Revoked = true
			found = true
		}
	}
	return found
}

// RevokeToken immediately revokes an API token by its TokenID.
func (a *Authorizer) RevokeToken(tokenID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.apiTokens {
		if p.TokenID == tokenID {
			p.Revoked = true
			return true
		}
	}
	return false
}

func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func ExtractBearer(authHeader string) string {
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func (a *Authorizer) AuthenticateAPI(bearer string, now time.Time) (*Principal, error) {
	if bearer == "" {
		return nil, ErrUnauthenticated
	}
	gotHash := HashToken(bearer)
	a.mu.RLock()
	defer a.mu.RUnlock()
	for storedHash, p := range a.apiTokens {
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(gotHash)) == 1 {
			if p.Revoked {
				return nil, ErrUnauthenticated
			}
			if p.ExpiresAt != nil && now.After(*p.ExpiresAt) {
				return nil, ErrUnauthenticated
			}
			return p, nil
		}
	}
	return nil, ErrUnauthenticated
}

func (a *Authorizer) AuthenticateAgent(bearer string) (*AgentPrincipal, error) {
	if bearer == "" {
		return nil, ErrUnauthenticated
	}
	gotHash := HashToken(bearer)
	a.mu.RLock()
	defer a.mu.RUnlock()
	for storedHash, ag := range a.agents {
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(gotHash)) == 1 {
			if ag.Revoked {
				return nil, ErrUnauthenticated
			}
			return ag, nil
		}
	}
	return nil, ErrUnauthenticated
}

// RequireCap checks capability without requiring a specific single network_id.
func RequireCap(p *Principal, cap Capability) error {
	if p == nil || p.Revoked {
		return ErrUnauthenticated
	}
	if !p.HasCapability(cap) {
		return fmt.Errorf("%w: missing capability %s", ErrForbidden, cap)
	}
	return nil
}

// RequireNetwork enforces capability AND a non-empty network_id inside token scope.
func RequireNetwork(p *Principal, cap Capability, networkID string) error {
	if err := RequireCap(p, cap); err != nil {
		return err
	}
	if strings.TrimSpace(networkID) == "" {
		return fmt.Errorf("%w: network_id is required", ErrForbidden)
	}
	if !p.CanAccessNetwork(networkID) {
		return fmt.Errorf("%w: network %s outside token scope", ErrForbidden, networkID)
	}
	return nil
}
