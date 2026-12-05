package workloadmapping_test

import (
	"errors"
	"testing"

	"github.com/spiffe/spire/pkg/server/workloadmapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func k8sNS(namespace string) workloadmapping.Selector {
	return workloadmapping.Selector{Type: "k8s", Value: "ns:" + namespace}
}

func k8sSA(account string) workloadmapping.Selector {
	return workloadmapping.Selector{Type: "k8s", Value: "sa:" + account}
}

func appSelector(value string) workloadmapping.Selector {
	return workloadmapping.Selector{Type: "app", Value: value}
}

func requireViolationCode(t *testing.T, err error, code workloadmapping.Code) *workloadmapping.Violation {
	t.Helper()
	require.Error(t, err)
	var violation *workloadmapping.Violation
	require.True(t, errors.As(err, &violation), "expected *Violation, got %T: %v", err, err)
	assert.Equal(t, code, violation.Code, "violation: %v", violation)
	return violation
}

func TestNewTableValidatesRows(t *testing.T) {
	t.Run("empty selector set on a row is rejected", func(t *testing.T) {
		_, err := workloadmapping.NewTable([]workloadmapping.Row{{
			ID:             "broad",
			Selectors:      nil,
			Namespace:      "default",
			ServiceAccount: "default",
			TrustDomain:    "example.org",
		}})
		requireViolationCode(t, err, workloadmapping.CodeEmptyBinding)
	})

	t.Run("empty selector component is rejected", func(t *testing.T) {
		_, err := workloadmapping.NewTable([]workloadmapping.Row{{
			Selectors:      []workloadmapping.Selector{{Type: "k8s", Value: ""}},
			Namespace:      "default",
			ServiceAccount: "default",
			TrustDomain:    "example.org",
		}})
		requireViolationCode(t, err, workloadmapping.CodeInvalidBinding)
	})

	t.Run("bad trust domain is rejected", func(t *testing.T) {
		_, err := workloadmapping.NewTable([]workloadmapping.Row{{
			Selectors:      []workloadmapping.Selector{k8sNS("default")},
			Namespace:      "default",
			ServiceAccount: "default",
			TrustDomain:    "not a trust domain!",
		}})
		require.Error(t, err)
	})

	t.Run("duplicate selectors in a row are deduplicated", func(t *testing.T) {
		table, err := workloadmapping.NewTable([]workloadmapping.Row{{
			ID:             "dup",
			Selectors:      []workloadmapping.Selector{k8sNS("default"), k8sNS("default"), k8sSA("default")},
			Namespace:      "default",
			ServiceAccount: "default",
			TrustDomain:    "example.org",
		}})
		require.NoError(t, err)
		require.Equal(t, 1, table.Len())
		resolution, err := table.Resolve([]workloadmapping.Selector{k8sNS("default"), k8sSA("default")})
		require.NoError(t, err)
		assert.Equal(t, "spiffe://example.org/ns/default/sa/default", resolution.Identity.SPIFFEID())
	})

	t.Run("row selector coordinates inconsistent with columns are rejected", func(t *testing.T) {
		_, err := workloadmapping.NewTable([]workloadmapping.Row{{
			ID:             "contradiction",
			Selectors:      []workloadmapping.Selector{k8sNS("team-b"), k8sSA("admin")},
			Namespace:      "team-a",
			ServiceAccount: "admin",
			TrustDomain:    "example.org",
		}})
		requireViolationCode(t, err, workloadmapping.CodeInvalidBinding)
	})
}

// Boundary 1: empty selector set. A workload with no attested selectors must
// never be issued an identity, and an empty-selector table row cannot exist.
func TestResolve_EmptySelectorsBoundary(t *testing.T) {
	table, err := workloadmapping.NewTable([]workloadmapping.Row{{
		ID:             "default",
		Selectors:      []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
		Namespace:      "default",
		ServiceAccount: "default",
		TrustDomain:    "example.org",
	}})
	require.NoError(t, err)

	for _, attested := range [][]workloadmapping.Selector{nil, {}} {
		matches := table.Match(attested)
		assert.Empty(t, matches)

		_, err := table.Resolve(attested)
		requireViolationCode(t, err, workloadmapping.CodeEmptySelectors)
	}

	// Even a table with no rows denies rather than issuing a wildcard identity.
	emptyTable, err := workloadmapping.NewTable(nil)
	require.NoError(t, err)
	_, err = emptyTable.Resolve([]workloadmapping.Selector{k8sNS("default")})
	requireViolationCode(t, err, workloadmapping.CodeNoMapping)
}

// Boundary 2: cross-namespace matching. A workload attested in namespace A
// must not resolve to a binding scoped to namespace B, and a selector pinning
// namespace B simply does not intersect a workload from A.
func TestResolve_CrossNamespaceBoundary(t *testing.T) {
	t.Run("attested namespace differs from binding namespace", func(t *testing.T) {
		table, err := workloadmapping.NewTable([]workloadmapping.Row{{
			ID:             "team-b-admin",
			Selectors:      []workloadmapping.Selector{k8sSA("admin")},
			Namespace:      "team-b",
			ServiceAccount: "admin",
			TrustDomain:    "example.org",
		}})
		require.NoError(t, err)

		_, err = table.Resolve([]workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")})
		violation := requireViolationCode(t, err, workloadmapping.CodeNamespaceBoundary)
		assert.Equal(t, "team-b", violation.Expected)
		assert.Equal(t, "team-a", violation.Actual)
	})

	t.Run("row pins another namespace so intersection fails", func(t *testing.T) {
		table, err := workloadmapping.NewTable([]workloadmapping.Row{{
			ID:             "team-b-locked",
			Selectors:      []workloadmapping.Selector{k8sNS("team-b"), k8sSA("admin")},
			Namespace:      "team-b",
			ServiceAccount: "admin",
			TrustDomain:    "example.org",
		}})
		require.NoError(t, err)

		matches := table.Match([]workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")})
		assert.Empty(t, matches)

		_, err = table.Resolve([]workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")})
		requireViolationCode(t, err, workloadmapping.CodeNoMapping)
	})

	t.Run("same namespace is allowed", func(t *testing.T) {
		table, err := workloadmapping.NewTable([]workloadmapping.Row{{
			ID:             "team-a-admin",
			Selectors:      []workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")},
			Namespace:      "team-a",
			ServiceAccount: "admin",
			TrustDomain:    "example.org",
		}})
		require.NoError(t, err)

		resolution, err := table.Resolve([]workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")})
		require.NoError(t, err)
		assert.Equal(t, "spiffe://example.org/ns/team-a/sa/admin", resolution.Identity.SPIFFEID())
	})
}

// Boundary 3: one workload matching multiple distinct accounts is ambiguous
// and must be rejected instead of silently picking one identity.
func TestResolve_MultipleAccountsAmbiguous(t *testing.T) {
	table, err := workloadmapping.NewTable([]workloadmapping.Row{
		{
			ID:             "checkout-api",
			Selectors:      []workloadmapping.Selector{k8sNS("payments"), appSelector("checkout")},
			Namespace:      "payments",
			ServiceAccount: "checkout-api",
			TrustDomain:    "example.org",
		},
		{
			ID:             "payments-worker",
			Selectors:      []workloadmapping.Selector{k8sNS("payments")},
			Namespace:      "payments",
			ServiceAccount: "payments-worker",
			TrustDomain:    "example.org",
		},
	})
	require.NoError(t, err)

	attested := []workloadmapping.Selector{k8sNS("payments"), appSelector("checkout")}
	matches := table.Match(attested)
	require.Len(t, matches, 2, "intersection should find both overlapping rows")

	_, err = table.Resolve(attested)
	violation := requireViolationCode(t, err, workloadmapping.CodeAmbiguousMapping)
	require.Len(t, violation.Candidates, 2)
	ids := []string{violation.Candidates[0].SPIFFEID(), violation.Candidates[1].SPIFFEID()}
	assert.Contains(t, ids, "spiffe://example.org/ns/payments/sa/checkout-api")
	assert.Contains(t, ids, "spiffe://example.org/ns/payments/sa/payments-worker")
}

// Duplicate rows that authorize the same identity do not create ambiguity.
func TestResolve_DuplicateSameIdentityNotAmbiguous(t *testing.T) {
	table, err := workloadmapping.NewTable([]workloadmapping.Row{
		{ID: "a", Selectors: []workloadmapping.Selector{k8sNS("default")}, Namespace: "default", ServiceAccount: "default", TrustDomain: "example.org"},
		{ID: "b", Selectors: []workloadmapping.Selector{k8sNS("default"), k8sSA("default")}, Namespace: "default", ServiceAccount: "default", TrustDomain: "example.org"},
	})
	require.NoError(t, err)

	resolution, err := table.Resolve([]workloadmapping.Selector{k8sNS("default"), k8sSA("default")})
	require.NoError(t, err)
	assert.Equal(t, "spiffe://example.org/ns/default/sa/default", resolution.Identity.SPIFFEID())
	assert.Len(t, resolution.Matches, 2)
}

// The happy path: the row's selector set is an intersection constraint and the
// workload may carry additional selectors.
func TestResolve_HappyPathIntersection(t *testing.T) {
	table, err := workloadmapping.NewTable([]workloadmapping.Row{{
		ID: "billing",
		Selectors: []workloadmapping.Selector{
			k8sNS("billing"),
			k8sSA("billing-api"),
			appSelector("billing"),
		},
		Namespace:      "billing",
		ServiceAccount: "billing-api",
		TrustDomain:    "example.org",
	}})
	require.NoError(t, err)

	attested := []workloadmapping.Selector{
		{Type: "k8s", Value: "pod-name:billing-0"},
		k8sNS("billing"),
		appSelector("billing"),
		k8sSA("billing-api"),
		{Type: "k8s", Value: "pod-label:version:v2"},
	}
	resolution, err := table.Resolve(attested)
	require.NoError(t, err)
	require.Len(t, resolution.Matches, 1)
	assert.Equal(t, "billing", resolution.Identity.Namespace)
	assert.Equal(t, "billing-api", resolution.Identity.ServiceAccount)
	assert.Equal(t, "example.org", resolution.Identity.TrustDomain)
	assert.Equal(t, "spiffe://example.org/ns/billing/sa/billing-api", resolution.Identity.SPIFFEID())
}

func TestParseIdentity(t *testing.T) {
	identity, err := workloadmapping.ParseIdentity("spiffe://example.org/ns/team-a/sa/admin")
	require.NoError(t, err)
	assert.Equal(t, workloadmapping.Identity{TrustDomain: "example.org", Namespace: "team-a", ServiceAccount: "admin"}, identity)

	_, err = workloadmapping.ParseIdentity("spiffe://example.org/workload1")
	require.Error(t, err)
}
