package svid_test

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/sirupsen/logrus/hooks/test"
	svidv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/svid/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/server/api/middleware"
	"github.com/spiffe/spire/pkg/server/api/rpccontext"
	svid "github.com/spiffe/spire/pkg/server/api/svid/v1"
	"github.com/spiffe/spire/pkg/server/workloadmapping"
	"github.com/spiffe/spire/test/fakes/fakedatastore"
	"github.com/spiffe/spire/test/fakes/fakeserverca"
	"github.com/spiffe/spire/test/grpctest"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// setupGuardSVIDTest wires the real workloadmapping.Guard into the SVID
// service and exposes the gRPC client plus the authorized-entry fake.
func setupGuardSVIDTest(t *testing.T, guard svid.IssuanceGuard) (svidv1.SVIDClient, *entryFetcher) {
	t.Helper()
	trustDomain := td
	ca := fakeserverca.New(t, trustDomain, &fakeserverca.Options{})
	ef := &entryFetcher{}
	ds := fakedatastore.New(t)
	rateLimiter := &fakeRateLimiter{count: 1}

	service := svid.New(svid.Config{
		EntryFetcher:  ef,
		ServerCA:      ca,
		TrustDomain:   trustDomain,
		DataStore:     ds,
		CATTL:         ca.X509CATTL(),
		Clock:         ca.Clock(),
		IssuanceGuard: guard,
	})

	logger, _ := test.NewNullLogger()
	overrideContext := func(ctx context.Context) context.Context {
		ctx = rpccontext.WithLogger(ctx, logger)
		ctx = rpccontext.WithRateLimiter(ctx, rateLimiter)
		ctx = rpccontext.WithCallerID(ctx, agentID)
		return ctx
	}

	server := grpctest.StartServer(t, func(s grpc.ServiceRegistrar) {
		svid.RegisterService(s, service)
	},
		grpctest.OverrideContext(overrideContext),
		grpctest.Middleware(middleware.WithAuditLog(false, false)),
	)
	conn := server.NewGRPCClient(t)
	t.Cleanup(server.Stop)

	return svidv1.NewSVIDClient(conn), ef
}

func guardTable(t *testing.T) *workloadmapping.Guard {
	t.Helper()
	store, err := workloadmapping.NewStoreFromRows([]workloadmapping.Row{
		{
			ID:             "default",
			Selectors:      []workloadmapping.Selector{{Type: "k8s", Value: "ns:default"}, {Type: "k8s", Value: "sa:default"}},
			Namespace:      "default",
			ServiceAccount: "default",
			TrustDomain:    "example.org",
		},
		{
			ID:             "team-a-admin",
			Selectors:      []workloadmapping.Selector{{Type: "k8s", Value: "ns:team-a"}, {Type: "k8s", Value: "sa:admin"}},
			Namespace:      "team-a",
			ServiceAccount: "admin",
			TrustDomain:    "example.org",
		},
		{
			ID:             "checkout-api",
			Selectors:      []workloadmapping.Selector{{Type: "k8s", Value: "ns:payments"}, {Type: "app", Value: "checkout"}},
			Namespace:      "payments",
			ServiceAccount: "checkout-api",
			TrustDomain:    "example.org",
		},
		{
			ID:             "payments-worker",
			Selectors:      []workloadmapping.Selector{{Type: "k8s", Value: "ns:payments"}},
			Namespace:      "payments",
			ServiceAccount: "payments-worker",
			TrustDomain:    "example.org",
		},
	})
	require.NoError(t, err)
	return workloadmapping.NewGuard(store)
}

func guardEntries() []*types.Entry {
	return []*types.Entry{
		{
			Id:        "good",
			SpiffeId:  &types.SPIFFEID{TrustDomain: "example.org", Path: "/ns/default/sa/default"},
			Selectors: []*types.Selector{{Type: "k8s", Value: "ns:default"}, {Type: "k8s", Value: "sa:default"}},
		},
		{
			Id:        "cross-namespace-subject",
			SpiffeId:  &types.SPIFFEID{TrustDomain: "example.org", Path: "/ns/team-b/sa/admin"},
			Selectors: []*types.Selector{{Type: "k8s", Value: "ns:team-a"}, {Type: "k8s", Value: "sa:admin"}},
		},
		{
			Id:        "ambiguous",
			SpiffeId:  &types.SPIFFEID{TrustDomain: "example.org", Path: "/ns/payments/sa/checkout-api"},
			Selectors: []*types.Selector{{Type: "k8s", Value: "ns:payments"}, {Type: "app", Value: "checkout"}},
		},
		{
			Id:        "empty-selectors",
			SpiffeId:  &types.SPIFFEID{TrustDomain: "example.org", Path: "/ns/default/sa/ghost"},
			Selectors: nil,
		},
		{
			Id:        "no-mapping",
			SpiffeId:  &types.SPIFFEID{TrustDomain: "example.org", Path: "/ns/nowhere/sa/ghost"},
			Selectors: []*types.Selector{{Type: "k8s", Value: "ns:nowhere"}, {Type: "k8s", Value: "sa:ghost"}},
		},
	}
}

// TestServiceBatchNewX509SVIDMappingGuard proves the guard runs before signing:
// a consistent entry is minted, while every mapping violation returns a
// PermissionDenied per-result status with no certificate.
func TestServiceBatchNewX509SVIDMappingGuard(t *testing.T) {
	client, ef := setupGuardSVIDTest(t, guardTable(t))
	ef.entries = guardEntries()
	ctx := context.Background()

	tests := []struct {
		name       string
		entryID    string
		wantCode   codes.Code
		wantSigned bool
	}{
		{name: "consistent mapping signs", entryID: "good", wantCode: codes.OK, wantSigned: true},
		{name: "cross namespace subject rejected", entryID: "cross-namespace-subject", wantCode: codes.PermissionDenied},
		{name: "ambiguous accounts rejected", entryID: "ambiguous", wantCode: codes.PermissionDenied},
		{name: "empty selectors rejected", entryID: "empty-selectors", wantCode: codes.PermissionDenied},
		{name: "missing mapping rejected", entryID: "no-mapping", wantCode: codes.PermissionDenied},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			csr := createCSR(t, &x509.CertificateRequest{})
			resp, err := client.BatchNewX509SVID(ctx, &svidv1.BatchNewX509SVIDRequest{
				Params: []*svidv1.NewX509SVIDParams{{EntryId: tt.entryID, Csr: csr}},
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Len(t, resp.Results, 1)
			result := resp.Results[0]
			require.NotNil(t, result.Status)
			require.Equal(t, int32(tt.wantCode), result.Status.Code, "status: %s", result.Status.Message)
			if tt.wantSigned {
				require.Equal(t, "OK", result.Status.Message)
				require.NotNil(t, result.Svid)
				require.NotEmpty(t, result.Svid.CertChain)
			} else {
				require.Nil(t, result.Svid, "no SVID must be returned for a rejected mapping")
				require.Contains(t, result.Status.Message, "mapping")
			}
		})
	}
}

// TestServiceNewJWTSVIDMappingGuardRejection covers the single-SVID JWT path:
// a mapping denial surfaces as a PermissionDenied gRPC error before token minting.
func TestServiceNewJWTSVIDMappingGuardRejection(t *testing.T) {
	client, ef := setupGuardSVIDTest(t, guardTable(t))
	ef.entries = guardEntries()

	_, err := client.NewJWTSVID(context.Background(), &svidv1.NewJWTSVIDRequest{
		EntryId:  "cross-namespace-subject",
		Audience: []string{"example-audience"},
	})
	require.Error(t, err)
	grpcStatus, ok := status.FromError(err)
	require.True(t, ok)
	require.Equal(t, codes.PermissionDenied, grpcStatus.Code())
	require.Contains(t, grpcStatus.Message(), "mapping")
}

// TestServiceSVIDWithoutGuardKeepsDefaultBehavior ensures a nil guard (the
// default Config used by existing tests) does not alter issuance.
func TestServiceSVIDWithoutGuardKeepsDefaultBehavior(t *testing.T) {
	client, ef := setupGuardSVIDTest(t, nil)
	ef.entries = []*types.Entry{guardEntries()[0]}

	csr := createCSR(t, &x509.CertificateRequest{})
	resp, err := client.BatchNewX509SVID(context.Background(), &svidv1.BatchNewX509SVIDRequest{
		Params: []*svidv1.NewX509SVIDParams{{EntryId: "good", Csr: csr}},
	})
	require.NoError(t, err)
	require.Len(t, resp.Results, 1)
	require.Equal(t, int32(codes.OK), resp.Results[0].Status.Code)
	require.NotNil(t, resp.Results[0].Svid)
}
