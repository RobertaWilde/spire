package workloadmapping_test

import (
	"testing"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/server/workloadmapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSelectorString(t *testing.T) {
	tests := []struct {
		raw     string
		want    workloadmapping.Selector
		wantErr bool
	}{
		{raw: "k8s:ns:default", want: workloadmapping.Selector{Type: "k8s", Value: "ns:default"}},
		{raw: "k8s:sa:payments-api", want: workloadmapping.Selector{Type: "k8s", Value: "sa:payments-api"}},
		{raw: "unix:uid:1000", want: workloadmapping.Selector{Type: "unix", Value: "uid:1000"}},
		{raw: "  k8s:pod-label:app:web  ", want: workloadmapping.Selector{Type: "k8s", Value: "pod-label:app:web"}},
		{raw: "no-colon", wantErr: true},
		{raw: ":value", wantErr: true},
		{raw: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, err := workloadmapping.ParseSelectorString(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestK8sCoordinates(t *testing.T) {
	namespace, ok := workloadmapping.K8sNamespace(workloadmapping.Selector{Type: "k8s", Value: "ns:payments"})
	require.True(t, ok)
	assert.Equal(t, "payments", namespace)

	account, ok := workloadmapping.K8sServiceAccount(workloadmapping.Selector{Type: "k8s", Value: "sa:checkout"})
	require.True(t, ok)
	assert.Equal(t, "checkout", account)

	// Legacy flat encoding.
	namespace, ok = workloadmapping.K8sNamespace(workloadmapping.Selector{Type: "k8s:ns", Value: "team-a"})
	require.True(t, ok)
	assert.Equal(t, "team-a", namespace)

	// Unrelated selector carries no coordinate.
	_, ok = workloadmapping.K8sNamespace(workloadmapping.Selector{Type: "k8s", Value: "pod-name:web-1"})
	assert.False(t, ok)
}

func TestWorkloadCoordinates(t *testing.T) {
	selectors := []workloadmapping.Selector{
		{Type: "k8s", Value: "pod-label:app:web"},
		{Type: "k8s", Value: "ns:payments"},
		{Type: "k8s", Value: "sa:checkout-api"},
	}
	ns, sa, hasNS, hasSA := workloadmapping.WorkloadCoordinates(selectors)
	assert.True(t, hasNS)
	assert.True(t, hasSA)
	assert.Equal(t, "payments", ns)
	assert.Equal(t, "checkout-api", sa)

	_, _, hasNS, hasSA = workloadmapping.WorkloadCoordinates(nil)
	assert.False(t, hasNS)
	assert.False(t, hasSA)
}

func TestParseServiceAccountPath(t *testing.T) {
	ns, sa, ok := workloadmapping.ParseServiceAccountPath("/ns/team-a/sa/admin")
	require.True(t, ok)
	assert.Equal(t, "team-a", ns)
	assert.Equal(t, "admin", sa)

	for _, path := range []string{"/workload1", "/ns/team-a", "/ns//sa/admin", "/ns/team-a/sa/", "/other/x/sa/y"} {
		_, _, ok := workloadmapping.ParseServiceAccountPath(path)
		assert.False(t, ok, "path %q should be rejected", path)
	}
}

func TestProtoConversions(t *testing.T) {
	proto := []*types.Selector{
		{Type: "k8s", Value: "ns:default"},
		nil,
		{Type: "unix", Value: "uid:1000"},
	}
	converted := workloadmapping.SelectorsFromProto(proto)
	require.Len(t, converted, 2)
	assert.Equal(t, workloadmapping.Selector{Type: "k8s", Value: "ns:default"}, converted[0])

	back := workloadmapping.ProtoFromSelectors(converted)
	require.Len(t, back, 2)
	assert.Equal(t, "unix", back[1].Type)
	assert.Equal(t, "uid:1000", back[1].Value)
}
