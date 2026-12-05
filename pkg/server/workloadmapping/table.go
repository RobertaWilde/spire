package workloadmapping

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Code is a stable machine-readable rejection reason.
type Code string

const (
	// CodeEmptySelectors means the workload presented no selectors at all.
	CodeEmptySelectors Code = "EMPTY_SELECTORS"
	// CodeEmptyBinding means a table row has no selector constraints.
	CodeEmptyBinding Code = "EMPTY_BINDING_SELECTORS"
	// CodeInvalidBinding means a row is malformed or internally inconsistent.
	CodeInvalidBinding Code = "INVALID_BINDING"
	// CodeNoMapping means no table row's selector constraints are satisfied.
	CodeNoMapping Code = "NO_MAPPING"
	// CodeNamespaceBoundary means a selector match crosses a namespace boundary.
	CodeNamespaceBoundary Code = "NAMESPACE_BOUNDARY"
	// CodeServiceAccountMismatch means the attested service account differs
	// from the account a matched binding authorizes.
	CodeServiceAccountMismatch Code = "SERVICE_ACCOUNT_MISMATCH"
	// CodeTrustDomainMismatch means the claimed trust domain differs from the
	// one the table binds the identity to.
	CodeTrustDomainMismatch Code = "TRUST_DOMAIN_MISMATCH"
	// CodeSubjectMismatch means the certificate subject SPIFFE ID does not
	// equal the identity resolved from the mapping table.
	CodeSubjectMismatch Code = "SUBJECT_MISMATCH"
	// CodeAmbiguousMapping means one workload selector set matches multiple
	// distinct service-account identities.
	CodeAmbiguousMapping Code = "AMBIGUOUS_MAPPING"
)

// Violation describes a rejected mapping/issuance decision.
type Violation struct {
	Code    Code
	Message string

	// Expected and Actual carry the conflicting coordinates when relevant.
	Expected string
	Actual   string

	// Candidates lists the distinct identities that matched for an ambiguous
	// workload.
	Candidates []Identity
}

func (v *Violation) Error() string {
	if v == nil {
		return "workloadmapping: unknown violation"
	}
	return "workloadmapping: " + v.Code.String() + ": " + v.Message
}

// String returns the code as a plain string.
func (c Code) String() string { return string(c) }

// AsViolation returns the *Violation wrapped by err, if any.
func AsViolation(err error) (*Violation, bool) {
	var violation *Violation
	if errors.As(err, &violation) {
		return violation, true
	}
	return nil, false
}

// Identity is the resolved "service account in a namespace in a trust domain".
type Identity struct {
	TrustDomain    string
	Namespace      string
	ServiceAccount string
}

// SPIFFEPath returns the conventional Kubernetes workload path
// "/ns/<namespace>/sa/<service-account>".
func (i Identity) SPIFFEPath() string {
	return "/ns/" + i.Namespace + "/sa/" + i.ServiceAccount
}

// SPIFFEID returns the full SPIFFE ID string.
func (i Identity) SPIFFEID() string {
	return "spiffe://" + i.TrustDomain + i.SPIFFEPath()
}

// ParseIdentity parses a Kubernetes-shaped SPIFFE ID into an Identity.
func ParseIdentity(raw string) (Identity, error) {
	id, err := spiffeid.FromString(raw)
	if err != nil {
		return Identity{}, fmt.Errorf("invalid SPIFFE ID %q: %w", raw, err)
	}
	namespace, account, ok := ParseServiceAccountPath(id.Path())
	if !ok {
		return Identity{}, fmt.Errorf("SPIFFE ID %q is not a /ns/<ns>/sa/<sa> workload identity", raw)
	}
	return Identity{TrustDomain: id.TrustDomain().String(), Namespace: namespace, ServiceAccount: account}, nil
}

// Validate checks that all coordinates are present and path-safe and that the
// trust domain parses.
func (i Identity) Validate() error {
	if _, err := spiffeid.TrustDomainFromString(i.TrustDomain); err != nil {
		return &Violation{Code: CodeInvalidBinding, Message: fmt.Sprintf("invalid trust domain %q: %v", i.TrustDomain, err)}
	}
	if !safePathComponent(i.Namespace) {
		return &Violation{Code: CodeInvalidBinding, Message: fmt.Sprintf("invalid namespace %q", i.Namespace)}
	}
	if !safePathComponent(i.ServiceAccount) {
		return &Violation{Code: CodeInvalidBinding, Message: fmt.Sprintf("invalid service account %q", i.ServiceAccount)}
	}
	return nil
}

// Row is one row of the selector -> service account -> trust domain table.
//
// Selectors is the conjunction of selector constraints a workload must attest
// for the row to apply (the row's selector set must be a subset of the
// workload's attested set). The row then authorizes exactly
// (Namespace, ServiceAccount) in TrustDomain.
type Row struct {
	// ID is an optional stable identifier used in logs and incremental updates.
	ID string `json:"id,omitempty"`
	// Selectors are the required intersection constraints. Must be non-empty.
	Selectors []Selector `json:"selectors"`
	// Namespace is the Kubernetes namespace boundary the binding is scoped to.
	Namespace string `json:"namespace"`
	// ServiceAccount is the Kubernetes service account the binding authorizes.
	ServiceAccount string `json:"service_account"`
	// TrustDomain is the trust domain the issued SPIFFE ID belongs to.
	TrustDomain string `json:"trust_domain"`
}

// Identity returns the identity authorized by the row.
func (r Row) Identity() Identity {
	return Identity{
		TrustDomain:    r.TrustDomain,
		Namespace:      r.Namespace,
		ServiceAccount: r.ServiceAccount,
	}
}

// Validate rejects rows that cannot safely participate in matching.
func (r Row) Validate() error {
	if len(r.Selectors) == 0 {
		return &Violation{
			Code:    CodeEmptyBinding,
			Message: fmt.Sprintf("binding %q has no selectors; an empty selector set would match every workload", r.ID),
		}
	}
	seen := make(map[Selector]struct{}, len(r.Selectors))
	for _, selector := range r.Selectors {
		if selector.Type == "" || selector.Value == "" {
			return &Violation{Code: CodeInvalidBinding, Message: fmt.Sprintf("binding %q has an empty selector: %q", r.ID, selector.String())}
		}
		if _, duplicate := seen[selector]; duplicate {
			continue
		}
		seen[selector] = struct{}{}
	}
	if err := r.Identity().Validate(); err != nil {
		return err
	}
	if err := checkRowCoordinates(r); err != nil {
		return err
	}
	return nil
}

// checkRowCoordinates enforces table-internal consistency: any Kubernetes
// namespace/service-account selector embedded in the row must agree with the
// structured columns. This prevents a row that declares ns=a while carrying a
// k8s:ns:b selector.
func checkRowCoordinates(row Row) error {
	for _, selector := range row.Selectors {
		if namespace, ok := K8sNamespace(selector); ok && namespace != row.Namespace {
			return &Violation{
				Code:     CodeInvalidBinding,
				Expected: row.Namespace,
				Actual:   namespace,
				Message: fmt.Sprintf("binding %q selector %q pins namespace %q but the row namespace is %q",
					row.ID, selector.String(), namespace, row.Namespace),
			}
		}
		if account, ok := K8sServiceAccount(selector); ok && account != row.ServiceAccount {
			return &Violation{
				Code:     CodeInvalidBinding,
				Expected: row.ServiceAccount,
				Actual:   account,
				Message: fmt.Sprintf("binding %q selector %q pins service account %q but the row service account is %q",
					row.ID, selector.String(), account, row.ServiceAccount),
			}
		}
	}
	return nil
}

// Match is a row that satisfied the selector intersection.
type Match struct {
	// RowIndex is the row position in the Table snapshot.
	RowIndex int
	// Row is the matched table row (a copy).
	Row Row
}

// Resolution is the unique identity authorized for a workload selector set.
type Resolution struct {
	// Identity is the single resolved identity when Resolve succeeds.
	Identity Identity
	// Matches are all rows whose selector constraints were satisfied.
	Matches []Match
	// WorkloadNamespace is the namespace extracted from the attested selectors.
	WorkloadNamespace string
	// WorkloadServiceAccount is the service account extracted from the attested selectors.
	WorkloadServiceAccount string
	// HasNamespace / HasServiceAccount report whether coordinates were attested.
	HasNamespace      bool
	HasServiceAccount bool
}

// Table is an immutable, indexed snapshot of the mapping table.
type Table struct {
	rows       []Row
	bySelector map[Selector][]int
}

// NewTable validates every row and builds the inverted selector index. On any
// invalid row it returns an error and no table.
func NewTable(rows []Row) (*Table, error) {
	table := &Table{
		rows:       make([]Row, 0, len(rows)),
		bySelector: make(map[Selector][]int),
	}
	for index, row := range rows {
		if err := row.Validate(); err != nil {
			return nil, fmt.Errorf("workloadmapping: invalid mapping row at index %d: %w", index, err)
		}
		deduped := make([]Selector, 0, len(row.Selectors))
		seen := make(map[Selector]struct{}, len(row.Selectors))
		for _, selector := range row.Selectors {
			if _, ok := seen[selector]; ok {
				continue
			}
			seen[selector] = struct{}{}
			deduped = append(deduped, selector)
			table.bySelector[selector] = append(table.bySelector[selector], index)
		}
		row.Selectors = deduped
		table.rows = append(table.rows, row)
	}
	return table, nil
}

// Len returns the number of rows in the snapshot.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.rows)
}

// Rows returns a deep-ish copy of the table rows.
func (t *Table) Rows() []Row {
	if t == nil {
		return nil
	}
	rows := make([]Row, len(t.rows))
	for i, row := range t.rows {
		row.Selectors = append([]Selector(nil), row.Selectors...)
		rows[i] = row
	}
	return rows
}

// Match returns every row whose required selector set is a subset of the
// workload's attested selector set. It uses the inverted index plus a hit
// counter so the cost scales with the selectors actually present and their
// postings rather than scanning every row for every selector.
func (t *Table) Match(attested []Selector) []Match {
	if t == nil || len(attested) == 0 || len(t.rows) == 0 {
		return nil
	}
	hits := make([]int, len(t.rows))
	seen := make(map[Selector]struct{}, len(attested))
	for _, selector := range attested {
		if _, ok := seen[selector]; ok {
			continue
		}
		seen[selector] = struct{}{}
		for _, rowIndex := range t.bySelector[selector] {
			hits[rowIndex]++
		}
	}
	matches := make([]Match, 0)
	for rowIndex, row := range t.rows {
		// Every distinct required selector contributed exactly one hit.
		if hits[rowIndex] == len(row.Selectors) {
			matches = append(matches, Match{RowIndex: rowIndex, Row: row})
		}
	}
	return matches
}

// Resolve computes the selector intersection, enforces the namespace and trust
// domain boundaries and the unique-account rule, and returns the single
// authorized identity. Any ambiguity or boundary violation is rejected.
func (t *Table) Resolve(attested []Selector) (*Resolution, error) {
	if len(attested) == 0 {
		return nil, &Violation{
			Code:    CodeEmptySelectors,
			Message: "workload presented an empty selector set; no identity can be authorized",
		}
	}
	matches := t.Match(attested)
	if len(matches) == 0 {
		return nil, &Violation{
			Code:    CodeNoMapping,
			Message: "no selector-to-service-account mapping intersects the workload selectors",
		}
	}
	namespace, account, hasNamespace, hasAccount := WorkloadCoordinates(attested)

	resolution := &Resolution{
		Matches:                matches,
		WorkloadNamespace:      namespace,
		WorkloadServiceAccount: account,
		HasNamespace:           hasNamespace,
		HasServiceAccount:      hasAccount,
	}

	distinctIdentities := make([]Identity, 0, len(matches))
	seenIdentity := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		row := match.Row
		if err := checkRowCoordinates(row); err != nil {
			return nil, err
		}
		if hasNamespace && namespace != row.Namespace {
			return nil, &Violation{
				Code:     CodeNamespaceBoundary,
				Expected: row.Namespace,
				Actual:   namespace,
				Message: fmt.Sprintf("workload namespace %q cannot match mapping bound to namespace %q (binding %q)",
					namespace, row.Namespace, row.ID),
			}
		}
		if hasAccount && account != row.ServiceAccount {
			return nil, &Violation{
				Code:     CodeServiceAccountMismatch,
				Expected: row.ServiceAccount,
				Actual:   account,
				Message: fmt.Sprintf("attested service account %q cannot match mapping for service account %q (binding %q)",
					account, row.ServiceAccount, row.ID),
			}
		}
		identity := row.Identity()
		key := identity.SPIFFEID()
		if _, ok := seenIdentity[key]; !ok {
			seenIdentity[key] = struct{}{}
			distinctIdentities = append(distinctIdentities, identity)
		}
	}

	if len(distinctIdentities) > 1 {
		candidates := make([]Identity, len(distinctIdentities))
		copy(candidates, distinctIdentities)
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].SPIFFEID() < candidates[j].SPIFFEID() })
		return nil, &Violation{
			Code:       CodeAmbiguousMapping,
			Candidates: candidates,
			Message: fmt.Sprintf("workload selectors match %d distinct service-account identities (%s); "+
				"refusing to issue an ambiguous identity", len(candidates), identityList(candidates)),
		}
	}
	resolution.Identity = distinctIdentities[0]
	return resolution, nil
}

func identityList(identities []Identity) string {
	parts := make([]string, 0, len(identities))
	for _, identity := range identities {
		parts = append(parts, identity.SPIFFEID())
	}
	return strings.Join(parts, ", ")
}
