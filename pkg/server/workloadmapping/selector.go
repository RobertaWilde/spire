// Package workloadmapping implements the server-side
// "selector -> service account -> trust domain" mapping table used to bind a
// workload's attested selectors to the exact SPIFFE identity it is allowed to
// receive.
//
// The package is intentionally self-contained: the Table is an immutable
// snapshot with an inverted selector index, the Store is a concurrency-safe
// holder that swaps snapshots atomically, and the Guard is the enforcement hook
// invoked by the SVID service immediately before a certificate is signed.
package workloadmapping

import (
	"fmt"
	"strings"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
)

// Selector is a workload selector key/value pair. It mirrors the SPIRE API
// representation (types.Selector) and the registration entry selector model.
//
// For Kubernetes workload attestation the canonical encoding is
// Type=="k8s", Value=="ns:<namespace>" and Type=="k8s", Value=="sa:<account>".
// The flat selector string "k8s:ns:default" parses to that same pair by splitting
// on the first colon.
type Selector struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// String renders the selector as the canonical "type:value" form.
func (s Selector) String() string {
	return s.Type + ":" + s.Value
}

// ParseSelectorString parses a "type:value" selector string by splitting on the
// first colon. The value may itself contain colons (e.g. "k8s:ns:default").
func ParseSelectorString(raw string) (Selector, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Selector{}, fmt.Errorf("workloadmapping: selector string is empty")
	}
	typ, value, ok := strings.Cut(raw, ":")
	if !ok || typ == "" {
		return Selector{}, fmt.Errorf("workloadmapping: invalid selector %q: expected type:value", raw)
	}
	return Selector{Type: typ, Value: value}, nil
}

// SelectorsFromProto converts API selectors into the package model, dropping
// nil entries.
func SelectorsFromProto(in []*types.Selector) []Selector {
	out := make([]Selector, 0, len(in))
	for _, selector := range in {
		if selector == nil {
			continue
		}
		out = append(out, Selector{Type: selector.Type, Value: selector.Value})
	}
	return out
}

// ProtoFromSelectors converts package selectors into API selectors.
func ProtoFromSelectors(in []Selector) []*types.Selector {
	out := make([]*types.Selector, 0, len(in))
	for _, selector := range in {
		out = append(out, &types.Selector{Type: selector.Type, Value: selector.Value})
	}
	return out
}

const (
	// k8sSelectorType is the selector type emitted by the Kubernetes workload
	// attestor. The sub-kind (ns/sa/pod-label/...) lives in the value.
	k8sSelectorType = "k8s"

	// Legacy flat encodings accepted for robustness with older configs and
	// hand-written tables: Type="k8s:ns", Value="<namespace>".
	k8sNamespaceSelectorType = "k8s:ns"
	k8sServiceAccountType    = "k8s:sa"

	k8sNamespacePrefix      = "ns:"
	k8sServiceAccountPrefix = "sa:"
)

// K8sNamespace returns the Kubernetes namespace carried by a namespace
// selector, if any.
func K8sNamespace(selector Selector) (string, bool) {
	switch selector.Type {
	case k8sSelectorType:
		if namespace, ok := strings.CutPrefix(selector.Value, k8sNamespacePrefix); ok && namespace != "" {
			return namespace, true
		}
	case k8sNamespaceSelectorType:
		if selector.Value != "" {
			return selector.Value, true
		}
	}
	return "", false
}

// K8sServiceAccount returns the Kubernetes service account name carried by a
// service-account selector, if any.
func K8sServiceAccount(selector Selector) (string, bool) {
	switch selector.Type {
	case k8sSelectorType:
		if account, ok := strings.CutPrefix(selector.Value, k8sServiceAccountPrefix); ok && account != "" {
			return account, true
		}
	case k8sServiceAccountType:
		if selector.Value != "" {
			return selector.Value, true
		}
	}
	return "", false
}

// WorkloadCoordinates extracts the attested Kubernetes namespace and service
// account from a selector set. A workload attestation emits at most one of each;
// if conflicting values are present the first one wins and the conflict is
// reported by the matcher through validation.
func WorkloadCoordinates(selectors []Selector) (namespace, serviceAccount string, hasNamespace, hasServiceAccount bool) {
	for _, selector := range selectors {
		if !hasNamespace {
			if ns, ok := K8sNamespace(selector); ok {
				namespace, hasNamespace = ns, true
			}
		}
		if !hasServiceAccount {
			if sa, ok := K8sServiceAccount(selector); ok {
				serviceAccount, hasServiceAccount = sa, true
			}
		}
	}
	return namespace, serviceAccount, hasNamespace, hasServiceAccount
}

// ParseServiceAccountPath parses the conventional Kubernetes workload SPIFFE
// path "/ns/<namespace>/sa/<service-account>".
func ParseServiceAccountPath(path string) (namespace, serviceAccount string, ok bool) {
	path = strings.TrimPrefix(path, "/")
	parts := strings.Split(path, "/")
	if len(parts) != 4 || parts[0] != "ns" || parts[2] != "sa" {
		return "", "", false
	}
	if parts[1] == "" || parts[3] == "" {
		return "", "", false
	}
	return parts[1], parts[3], true
}

// safePathComponent reports whether value can be embedded as a single SPIFFE
// path segment. It rejects separators, whitespace and control characters that
// would break the namespace/service-account boundary.
func safePathComponent(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for _, r := range value {
		if r <= ' ' || r == '/' || r == ':' || r == '@' || r == '?' || r == '#' || r == '%' {
			return false
		}
	}
	return true
}
