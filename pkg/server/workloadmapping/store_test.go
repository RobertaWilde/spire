package workloadmapping_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/spire/pkg/server/workloadmapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sampleRows(prefix string, count int) []workloadmapping.Row {
	rows := make([]workloadmapping.Row, 0, count)
	for i := 0; i < count; i++ {
		rows = append(rows, workloadmapping.Row{
			ID:             fmt.Sprintf("%s-%03d", prefix, i),
			Selectors:      []workloadmapping.Selector{k8sNS("ns"), k8sSA(fmt.Sprintf("sa-%03d", i))},
			Namespace:      "ns",
			ServiceAccount: fmt.Sprintf("sa-%03d", i),
			TrustDomain:    "example.org",
		})
	}
	return rows
}

func TestStoreReplaceAllInvalidKeepsSnapshot(t *testing.T) {
	store := workloadmapping.NewStore()
	require.NoError(t, store.ReplaceAll(sampleRows("good", 3)))
	require.Equal(t, uint64(1), store.Version())
	require.Equal(t, 3, store.Snapshot().Len())

	// An invalid update must be rejected without mutating the live snapshot.
	bad := []workloadmapping.Row{{ID: "bad", Selectors: nil, Namespace: "ns", ServiceAccount: "sa", TrustDomain: "example.org"}}
	err := store.ReplaceAll(bad)
	require.Error(t, err)
	requireViolationCode(t, err, workloadmapping.CodeEmptyBinding)

	require.Equal(t, uint64(1), store.Version(), "failed update must not bump version")
	require.Equal(t, 3, store.Snapshot().Len())
	resolution, err := store.Snapshot().Resolve([]workloadmapping.Selector{k8sNS("ns"), k8sSA("sa-001")})
	require.NoError(t, err)
	assert.Equal(t, "spiffe://example.org/ns/ns/sa/sa-001", resolution.Identity.SPIFFEID())

	// A valid update publishes a new snapshot and bumps the version.
	require.NoError(t, store.ReplaceAll(sampleRows("new", 2)))
	require.Equal(t, uint64(2), store.Version())
	require.Equal(t, 2, store.Snapshot().Len())
}

func TestStoreUpsertAndDelete(t *testing.T) {
	store := workloadmapping.NewStore()

	require.NoError(t, store.UpsertRow(workloadmapping.Row{
		ID: "svc", Selectors: []workloadmapping.Selector{k8sNS("ns"), k8sSA("one")},
		Namespace: "ns", ServiceAccount: "one", TrustDomain: "example.org",
	}))
	require.Equal(t, 1, store.Snapshot().Len())

	// Same ID replaces the row instead of appending.
	require.NoError(t, store.UpsertRow(workloadmapping.Row{
		ID: "svc", Selectors: []workloadmapping.Selector{k8sNS("ns"), k8sSA("two")},
		Namespace: "ns", ServiceAccount: "two", TrustDomain: "example.org",
	}))
	require.Equal(t, 1, store.Snapshot().Len())
	resolution, err := store.Snapshot().Resolve([]workloadmapping.Selector{k8sNS("ns"), k8sSA("two")})
	require.NoError(t, err)
	assert.Equal(t, "two", resolution.Identity.ServiceAccount)

	// Row without ID is appended.
	require.NoError(t, store.UpsertRow(workloadmapping.Row{
		Selectors: []workloadmapping.Selector{k8sNS("ns"), k8sSA("three")},
		Namespace: "ns", ServiceAccount: "three", TrustDomain: "example.org",
	}))
	require.Equal(t, 2, store.Snapshot().Len())

	found, err := store.DeleteRow("svc")
	require.NoError(t, err)
	assert.True(t, found)
	require.Equal(t, 1, store.Snapshot().Len())

	found, err = store.DeleteRow("missing")
	require.NoError(t, err)
	assert.False(t, found)
}

// Boundary 4: selectors are updated concurrently while matchers read the table.
// Run under `go test -race`; the atomic snapshot swap and write serialization
// must keep every reader observing a valid table and never race.
func TestStoreConcurrentUpdatesAndReads(t *testing.T) {
	store, err := workloadmapping.NewStoreFromRows(sampleRows("base", 16))
	require.NoError(t, err)

	const duration = 200 * time.Millisecond
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Writers repeatedly replace and upsert the table with varying contents.
	for writer := 0; writer < 4; writer++ {
		wg.Add(1)
		go func(writer int) {
			defer wg.Done()
			iteration := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				if iteration%3 == 0 {
					_ = store.UpsertRow(workloadmapping.Row{
						ID:             fmt.Sprintf("w%d-%d", writer, iteration),
						Selectors:      []workloadmapping.Selector{k8sNS("ns"), k8sSA(fmt.Sprintf("w-%d", iteration%8))},
						Namespace:      "ns",
						ServiceAccount: fmt.Sprintf("w-%d", iteration%8),
						TrustDomain:    "example.org",
					})
				} else {
					_ = store.ReplaceAll(sampleRows(fmt.Sprintf("w%d-%d", writer, iteration), (iteration%20)+1))
				}
				iteration++
			}
		}(writer)
	}

	// Readers continuously match and resolve against the current snapshot.
	for reader := 0; reader < 8; reader++ {
		wg.Add(1)
		go func(reader int) {
			defer wg.Done()
			selectors := []workloadmapping.Selector{k8sNS("ns"), k8sSA(fmt.Sprintf("sa-%03d", reader%16))}
			for {
				select {
				case <-stop:
					return
				default:
				}
				snapshot := store.Snapshot()
				_ = snapshot.Match(selectors)
				_, _ = snapshot.Resolve(selectors)
				_ = store.Version()
			}
		}(reader)
	}

	time.Sleep(duration)
	close(stop)
	wg.Wait()

	// After the storm the store is still usable and internally consistent.
	snapshot := store.Snapshot()
	assert.Greater(t, snapshot.Len(), 0)
	_, err = snapshot.Resolve([]workloadmapping.Selector{k8sNS("ns"), k8sSA("sa-000")})
	// The final writer content may or may not contain sa-000; either a valid
	// resolution or a structured no-mapping violation is acceptable, but not a
	// panic or race.
	if err != nil {
		violation, ok := workloadmapping.AsViolation(err)
		require.True(t, ok)
		assert.Equal(t, workloadmapping.CodeNoMapping, violation.Code)
	}
}
