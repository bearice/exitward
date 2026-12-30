// Package k8s is a read-only, dependency-free Kubernetes / K3s Pod workload
// identity adapter. It LISTs and WATCHes Pods (and optionally ReplicaSets)
// over the API server's REST interface and binds each eligible Pod IP inside
// the configured pod_cidrs allowlist to a stable logical-workload host
// (k8s-<namespace>-<workload>-<12 hex identity digest>, role container)
// through host_address_bindings rows with source k8s_pod.
//
// Safety: hostNetwork Pods (node IPs), Succeeded/Failed Pods, excluded
// namespaces and IPs outside pod_cidrs are never bound; k8s_pod bindings rank
// below named/operator-owned and static_inventory bindings and so can never
// displace them (store.ErrBindingPrecedence). Nothing here writes to the
// Kubernetes API or to egress policy.
package k8s

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/store"
)

// Workload kinds produced by ResolveWorkload besides raw owner kinds.
const (
	KindPod                = "Pod"
	KindDeployment         = "Deployment"
	KindReplicaSet         = "ReplicaSet"
	KindJob                = "Job"
	KindCronJob            = "CronJob"
	KindNamespace          = "Namespace"
	KindEphemeralRunner    = "EphemeralRunner"
	KindEphemeralRunnerSet = "EphemeralRunnerSet"

	// AggregateWorkload is the workload name of an aggregated namespace.
	AggregateWorkload = "*"

	maxHostIDLen = 64
	// HostIDDigestHex is the length of the identity digest suffix of every
	// workload host ID.
	HostIDDigestHex   = 12
	maxDisplayNameLen = 128
	// identityDomain separates workload identity digests from any other
	// SHA-256 use (bump the version to deliberately re-key every host).
	identityDomain = "exitward/k8s-workload-identity/v1"
)

var (
	// podTemplateHashRe matches the pod-template-hash suffix a Deployment
	// appends to its ReplicaSet names (hex, or the rand.SafeEncodeString
	// alphabet used by current Kubernetes releases).
	podTemplateHashRe = regexp.MustCompile(`^(.+)-[0-9a-fbcdfghjklmnpqrstvwxz]{5,10}$`)
	// cronJobChildRe matches a CronJob-created Job name: <cronjob>-<scheduled
	// unix minutes>.
	cronJobChildRe = regexp.MustCompile(`^(.+)-[0-9]{8,10}$`)
	// ephemeralRunnerRe matches an actions-runner-controller EphemeralRunner
	// name: <ephemeral-runner-set>-runner-<random>.
	ephemeralRunnerRe = regexp.MustCompile(`^(.+)-runner-[0-9a-z]{4,10}$`)
	kindRe            = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,62}$`)
)

// Workload is the stable logical identity a Pod is attributed to.
type Workload struct {
	Namespace   string
	Kind        string
	Name        string // AggregateWorkload for aggregated namespaces
	HostID      string
	DisplayName string
}

// OwnerReference is metadata.ownerReferences[].
type OwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller,omitempty"`
}

// ObjectMeta is the subset of metadata the adapter reads.
type ObjectMeta struct {
	Name              string           `json:"name"`
	Namespace         string           `json:"namespace"`
	UID               string           `json:"uid"`
	ResourceVersion   string           `json:"resourceVersion"`
	CreationTimestamp string           `json:"creationTimestamp"`
	OwnerReferences   []OwnerReference `json:"ownerReferences"`
}

// PodIP is status.podIPs[].
type PodIP struct {
	IP string `json:"ip"`
}

// Pod is the subset of a core/v1 Pod the adapter reads.
type Pod struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		HostNetwork bool   `json:"hostNetwork"`
		NodeName    string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase  string  `json:"phase"`
		PodIP  string  `json:"podIP"`
		PodIPs []PodIP `json:"podIPs"`
	} `json:"status"`
}

// ListMeta is a list's metadata.
type ListMeta struct {
	ResourceVersion string `json:"resourceVersion"`
	Continue        string `json:"continue"`
}

// PodList is GET /api/v1/pods.
type PodList struct {
	Metadata ListMeta `json:"metadata"`
	Items    []Pod    `json:"items"`
}

// ReplicaSet is the subset of an apps/v1 ReplicaSet the adapter reads.
type ReplicaSet struct {
	Metadata ObjectMeta `json:"metadata"`
}

// ReplicaSetList is GET /apis/apps/v1/replicasets.
type ReplicaSetList struct {
	Metadata ListMeta     `json:"metadata"`
	Items    []ReplicaSet `json:"items"`
}

// WatchEvent is one line of a watch stream.
type WatchEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

// Status is a metav1.Status (watch ERROR events, error bodies).
type Status struct {
	Kind    string `json:"kind"`
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// ControllerOf returns the controller owner reference (controller: true),
// else the first one, else nil.
func ControllerOf(refs []OwnerReference) *OwnerReference {
	for i := range refs {
		if refs[i].Controller != nil && *refs[i].Controller {
			return &refs[i]
		}
	}
	if len(refs) > 0 {
		return &refs[0]
	}
	return nil
}

// ReplicaSetOwners maps "namespace/replicaset" to its owning Deployment
// name ("" when the ReplicaSet has no Deployment controller).
func ReplicaSetOwners(items []ReplicaSet) map[string]string {
	out := make(map[string]string, len(items))
	for _, rs := range items {
		if rs.Metadata.Namespace == "" || rs.Metadata.Name == "" {
			continue
		}
		dep := ""
		if o := ControllerOf(rs.Metadata.OwnerReferences); o != nil && o.Kind == KindDeployment && o.Name != "" {
			dep = o.Name
		}
		out[rs.Metadata.Namespace+"/"+rs.Metadata.Name] = dep
	}
	return out
}

// ResolveWorkload maps a Pod to its logical workload. rsOwners may be nil
// (ReplicaSet lookup unavailable: the pod-template-hash suffix is stripped);
// aggregate lists namespaces collapsed into one k8s-<namespace> host.
func ResolveWorkload(p *Pod, rsOwners map[string]string, aggregate map[string]bool) Workload {
	ns := p.Metadata.Namespace
	if aggregate[ns] {
		return newWorkload(ns, KindNamespace, AggregateWorkload)
	}
	o := ControllerOf(p.Metadata.OwnerReferences)
	if o == nil || o.Name == "" || !kindRe.MatchString(o.Kind) {
		return newWorkload(ns, KindPod, p.Metadata.Name)
	}
	switch o.Kind {
	case KindReplicaSet:
		if dep, ok := rsOwners[ns+"/"+o.Name]; ok {
			if dep != "" {
				return newWorkload(ns, KindDeployment, dep)
			}
			return newWorkload(ns, KindReplicaSet, o.Name)
		}
		if m := podTemplateHashRe.FindStringSubmatch(o.Name); m != nil {
			return newWorkload(ns, KindDeployment, m[1])
		}
		return newWorkload(ns, KindReplicaSet, o.Name)
	case KindJob:
		if m := cronJobChildRe.FindStringSubmatch(o.Name); m != nil {
			return newWorkload(ns, KindCronJob, m[1])
		}
		return newWorkload(ns, KindJob, o.Name)
	case KindEphemeralRunner:
		if m := ephemeralRunnerRe.FindStringSubmatch(o.Name); m != nil {
			return newWorkload(ns, KindEphemeralRunnerSet, m[1])
		}
		return newWorkload(ns, KindEphemeralRunner, o.Name)
	case "Node":
		// Static (mirror) Pod: <name>-<node>.
		name := strings.TrimSuffix(p.Metadata.Name, "-"+o.Name)
		if name == "" {
			name = p.Metadata.Name
		}
		return newWorkload(ns, KindPod, name)
	}
	// StatefulSet, DaemonSet, CronJob, EphemeralRunnerSet and any custom
	// controller: the controller object is the workload.
	return newWorkload(ns, o.Kind, o.Name)
}

func newWorkload(ns, kind, name string) Workload {
	display := ns + "/" + name
	if len(display) > maxDisplayNameLen {
		display = truncateUTF8(display, maxDisplayNameLen)
	}
	return Workload{Namespace: ns, Kind: kind, Name: name, HostID: HostID(ns, kind, name), DisplayName: display}
}

// Sanitize lowercases s and replaces every character outside [a-z0-9._-]
// with '-'.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

// IdentityDigest returns the first HostIDDigestHex hex digits of a
// domain-separated SHA-256 over the canonical, length-delimited workload
// identity tuple (namespace, kind, name). Every field is prefixed with its
// 8-byte big-endian length, so no two distinct tuples share an encoding
// (unlike "namespace-name", where "a"/"b-c" and "a-b"/"c" coincide).
func IdentityDigest(namespace, kind, name string) string {
	h := sha256.New()
	var l [8]byte
	for _, f := range []string{identityDomain, namespace, kind, name} {
		binary.BigEndian.PutUint64(l[:], uint64(len(f)))
		h.Write(l[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))[:HostIDDigestHex]
}

// HostID returns the deterministic, observation-order-independent host ID of
// a workload: "k8s-" + a readable sanitized slug ("<ns>-<name>", or "<ns>"
// for an aggregated namespace; truncated to fit 64 characters) + "-" +
// IdentityDigest(namespace, kind, name). The slug is cosmetic: identity comes
// only from the digest suffix, so workloads whose slugs coincide (a/b-c vs
// a-b/c, or a Deployment and a StatefulSet named alike) always get distinct
// IDs, and the ID never depends on which other workloads exist or on
// process restarts. An aggregated namespace hashes the tuple
// (namespace, "Namespace", "*"); "*" is not a valid Kubernetes object name,
// so it is disjoint from every real workload tuple.
func HostID(namespace, kind, workload string) string {
	slug := Sanitize(namespace)
	if workload != AggregateWorkload {
		slug += "-" + Sanitize(workload)
	}
	if max := maxHostIDLen - len(store.K8sHostPrefix) - 1 - HostIDDigestHex; len(slug) > max {
		slug = slug[:max]
	}
	slug = strings.Trim(slug, "-._")
	if slug == "" {
		slug = "w"
	}
	return store.K8sHostPrefix + slug + "-" + IdentityDigest(namespace, kind, workload)
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func tagSlug(prefix, v string) string {
	t := strings.Trim(prefix+Sanitize(strings.ReplaceAll(v, "_", "-")), "-.")
	if len(t) > hostctx.MaxTagLen {
		t = strings.TrimRight(t[:hostctx.MaxTagLen], "-._")
	}
	return t
}

// SeedContext is the advisory host context seeded on a newly created k8s-*
// host (never written to an existing host). Tags use the hostctx tag
// alphabet ([a-z0-9._-]) so an operator can round-trip the context through
// update_host_context unchanged.
func SeedContext(w Workload, clusterName string) json.RawMessage {
	c := &hostctx.Context{
		Summary: fmt.Sprintf("Kubernetes %s %s/%s (cluster %s)", w.Kind, w.Namespace, w.Name, clusterName),
		Tags:    []string{"k8s", tagSlug("ns-", w.Namespace), tagSlug("kind-", w.Kind)},
	}
	if err := hostctx.Normalize(c); err != nil {
		c = &hostctx.Context{Tags: []string{"k8s"}}
	}
	return json.RawMessage(hostctx.Canonical(c))
}
