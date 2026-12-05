package workloadmapping_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/spiffe/spire/pkg/server/workloadmapping"
	"github.com/stretchr/testify/require"
)

// perfGate is the required matching latency budget for a 100k-selector table.
const perfGate = 500 * time.Millisecond

// buildDistinctSelectorsTable builds 100,000 rows each keyed by a distinct
// service-account selector (100k selector constraints total).
func buildDistinctSelectorsTable(b testing.TB) *workloadmapping.Table {
	b.Helper()
	rows := make([]workloadmapping.Row, 0, 100000)
	for i := 0; i < 100000; i++ {
		account := fmt.Sprintf("perf-%06d", i)
		rows = append(rows, workloadmapping.Row{
			ID:             account,
			Selectors:      []workloadmapping.Selector{k8sSA(account)},
			Namespace:      "perf",
			ServiceAccount: account,
			TrustDomain:    "example.org",
		})
	}
	table, err := workloadmapping.NewTable(rows)
	require.NoError(b, err)
	return table
}

// buildSharedNamespaceTable builds 100,000 rows that all share the same
// namespace selector, producing a 100k-entry inverted posting list (the
// adversarial fan-out case for index-based intersection).
func buildSharedNamespaceTable(b testing.TB) *workloadmapping.Table {
	b.Helper()
	rows := make([]workloadmapping.Row, 0, 100000)
	for i := 0; i < 100000; i++ {
		account := fmt.Sprintf("svc-%06d", i)
		rows = append(rows, workloadmapping.Row{
			ID: account,
			Selectors: []workloadmapping.Selector{
				k8sNS("prod"),
				k8sSA(account),
			},
			Namespace:      "prod",
			ServiceAccount: account,
			TrustDomain:    "example.org",
		})
	}
	table, err := workloadmapping.NewTable(rows)
	require.NoError(b, err)
	return table
}

// TestResolve_100kDistinctSelectorsUnder500ms enforces the performance gate
// for a table with 100,000 distinct selectors.
func TestResolve_100kDistinctSelectorsUnder500ms(t *testing.T) {
	table := buildDistinctSelectorsTable(t)
	attested := []workloadmapping.Selector{k8sNS("perf"), k8sSA("perf-099999")}

	start := time.Now()
	resolution, err := table.Resolve(attested)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Equal(t, "perf-099999", resolution.Identity.ServiceAccount)
	t.Logf("Resolve over %d distinct-selector rows took %s (gate %s)", table.Len(), elapsed, perfGate)
	require.Less(t, elapsed, perfGate, "100k-selector match exceeded 500ms")
}

// TestResolve_100kSharedPostingUnder500ms enforces the gate under a 100k
// posting-list fan-out.
func TestResolve_100kSharedPostingUnder500ms(t *testing.T) {
	table := buildSharedNamespaceTable(t)
	attested := []workloadmapping.Selector{k8sNS("prod"), k8sSA("svc-050000")}

	start := time.Now()
	resolution, err := table.Resolve(attested)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Equal(t, "svc-050000", resolution.Identity.ServiceAccount)
	t.Logf("Resolve with a 100k shared posting took %s (gate %s)", elapsed, perfGate)
	require.Less(t, elapsed, perfGate, "100k-selector match exceeded 500ms")
}

func BenchmarkResolve_100kDistinctSelectors(b *testing.B) {
	table := buildDistinctSelectorsTable(b)
	attested := []workloadmapping.Selector{k8sNS("perf"), k8sSA("perf-099999")}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := table.Resolve(attested)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMatch_100kSharedPosting(b *testing.B) {
	table := buildSharedNamespaceTable(b)
	attested := []workloadmapping.Selector{k8sNS("prod"), k8sSA("svc-050000")}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		matches := table.Match(attested)
		if len(matches) != 1 {
			b.Fatalf("expected 1 match, got %d", len(matches))
		}
	}
}

func BenchmarkNewTable_100k(b *testing.B) {
	rows := make([]workloadmapping.Row, 0, 100000)
	for i := 0; i < 100000; i++ {
		account := fmt.Sprintf("perf-%06d", i)
		rows = append(rows, workloadmapping.Row{
			ID:             account,
			Selectors:      []workloadmapping.Selector{k8sSA(account)},
			Namespace:      "perf",
			ServiceAccount: account,
			TrustDomain:    "example.org",
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := workloadmapping.NewTable(rows); err != nil {
			b.Fatal(err)
		}
	}
}
