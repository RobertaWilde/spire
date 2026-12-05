package workloadmapping_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/server/workloadmapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testGuard(t *testing.T) *workloadmapping.Guard {
	t.Helper()
	store, err := workloadmapping.NewStoreFromRows([]workloadmapping.Row{
		{
			ID:             "default",
			Selectors:      []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
			Namespace:      "default",
			ServiceAccount: "default",
			TrustDomain:    "example.org",
		},
		{
			ID:             "team-a-admin",
			Selectors:      []workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")},
			Namespace:      "team-a",
			ServiceAccount: "admin",
			TrustDomain:    "example.org",
		},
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
	return workloadmapping.NewGuard(store)
}

func protoSelectors(selectors ...workloadmapping.Selector) []*types.Selector {
	return workloadmapping.ProtoFromSelectors(selectors)
}

func spiiffeID(trustDomain, path string) *types.SPIFFEID {
	return &types.SPIFFEID{TrustDomain: trustDomain, Path: path}
}

func TestGuardAuthorizeIssuance(t *testing.T) {
	guard := testGuard(t)
	ctx := context.Background()

	tests := []struct {
		name        string
		selectors   []workloadmapping.Selector
		subject     *types.SPIFFEID
		wantCode    workloadmapping.Code
		wantAllowed bool
	}{
		{
			name:        "exact mapping and matching subject allowed",
			selectors:   []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
			subject:     spiiffeID("example.org", "/ns/default/sa/default"),
			wantAllowed: true,
		},
		{
			name:        "extra attested selectors still allowed",
			selectors:   []workloadmapping.Selector{k8sNS("default"), k8sSA("default"), appSelector("web"), {Type: "k8s", Value: "pod-name:web-0"}},
			subject:     spiiffeID("example.org", "/ns/default/sa/default"),
			wantAllowed: true,
		},
		{
			name:      "cross namespace certificate subject rejected",
			selectors: []workloadmapping.Selector{k8sNS("team-a"), k8sSA("admin")},
			subject:   spiiffeID("example.org", "/ns/team-b/sa/admin"),
			wantCode:  workloadmapping.CodeSubjectMismatch,
		},
		{
			name:      "wrong service account in subject rejected",
			selectors: []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
			subject:   spiiffeID("example.org", "/ns/default/sa/impersonator"),
			wantCode:  workloadmapping.CodeSubjectMismatch,
		},
		{
			name:      "trust domain mismatch rejected",
			selectors: []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
			subject:   spiiffeID("evil.example", "/ns/default/sa/default"),
			wantCode:  workloadmapping.CodeTrustDomainMismatch,
		},
		{
			name:      "empty workload selectors rejected",
			selectors: nil,
			subject:   spiiffeID("example.org", "/ns/default/sa/default"),
			wantCode:  workloadmapping.CodeEmptySelectors,
		},
		{
			name:      "no intersecting mapping rejected",
			selectors: []workloadmapping.Selector{k8sNS("nowhere"), k8sSA("ghost")},
			subject:   spiiffeID("example.org", "/ns/nowhere/sa/ghost"),
			wantCode:  workloadmapping.CodeNoMapping,
		},
		{
			name:      "ambiguous overlapping mappings rejected",
			selectors: []workloadmapping.Selector{k8sNS("payments"), appSelector("checkout")},
			subject:   spiiffeID("example.org", "/ns/payments/sa/checkout-api"),
			wantCode:  workloadmapping.CodeAmbiguousMapping,
		},
		{
			name:      "missing subject rejected",
			selectors: []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
			subject:   nil,
			wantCode:  workloadmapping.CodeSubjectMismatch,
		},
		{
			name:      "non k8s shaped subject rejected",
			selectors: []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
			subject:   spiiffeID("example.org", "/workload1"),
			wantCode:  workloadmapping.CodeSubjectMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := guard.AuthorizeWorkloadIssuance(ctx, protoSelectors(tt.selectors...), tt.subject)
			if tt.wantAllowed {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			violation, ok := workloadmapping.AsViolation(err)
			require.True(t, ok, "expected *Violation, got %T: %v", err, err)
			assert.Equal(t, tt.wantCode, violation.Code, "message: %s", violation.Message)
		})
	}
}

// The guard must observe concurrent table updates through its store.
func TestGuardSeesStoreUpdates(t *testing.T) {
	store := workloadmapping.NewStore()
	guard := workloadmapping.NewGuard(store)
	ctx := context.Background()

	err := guard.AuthorizeWorkloadIssuance(ctx, protoSelectors(k8sNS("default"), k8sSA("default")),
		spiiffeID("example.org", "/ns/default/sa/default"))
	requireViolationCode(t, err, workloadmapping.CodeNoMapping)

	require.NoError(t, store.ReplaceAll([]workloadmapping.Row{{
		ID:             "default",
		Selectors:      []workloadmapping.Selector{k8sNS("default"), k8sSA("default")},
		Namespace:      "default",
		ServiceAccount: "default",
		TrustDomain:    "example.org",
	}}))

	require.NoError(t, guard.AuthorizeWorkloadIssuance(ctx, protoSelectors(k8sNS("default"), k8sSA("default")),
		spiiffeID("example.org", "/ns/default/sa/default")))
}

func TestLoadGuardFile_Example(t *testing.T) {
	path := filepath.Join("..", "..", "..", "conf", "server", "workload_mappings.example.json")
	guard, err := workloadmapping.LoadGuardFile(path)
	require.NoError(t, err)
	require.NotNil(t, guard)

	err = guard.AuthorizeWorkloadIssuance(context.Background(),
		protoSelectors(k8sNS("payments"), k8sSA("payments-api"), appSelector("payments")),
		spiiffeID("example.org", "/ns/payments/sa/payments-api"))
	require.NoError(t, err)

	err = guard.AuthorizeWorkloadIssuance(context.Background(),
		protoSelectors(k8sNS("payments"), k8sSA("payments-api"), appSelector("payments")),
		spiiffeID("example.org", "/ns/payments/sa/other"))
	requireViolationCode(t, err, workloadmapping.CodeSubjectMismatch)
}

func TestLoadRowsJSONRejectsEmpty(t *testing.T) {
	_, err := workloadmapping.LoadRowsJSON([]byte(`{"version":1,"bindings":[]}`))
	require.Error(t, err)
}
