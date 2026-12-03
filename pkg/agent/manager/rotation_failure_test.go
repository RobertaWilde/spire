package manager

import (
	"context"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	entryv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/entry/v1"
	svidv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/svid/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/agent/manager/storecache"
	"github.com/spiffe/spire/pkg/agent/workloadkey"
	commonapi "github.com/spiffe/spire/pkg/common/api"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakeagentcatalog"
	"github.com/spiffe/spire/test/fakes/fakeagentkeymanager"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestX509SVIDRotationFailureIsolation(t *testing.T) {
	const failingEntryID = "0002"

	for _, tt := range []struct {
		name     string
		err      error
		expected RotationFailureReason
	}{
		{
			name:     "attestation failure",
			err:      status.Error(codes.Unavailable, "workload attestation failed"),
			expected: RotationFailureReasonAttestation,
		},
		{
			name:     "node unreachable",
			err:      status.Error(codes.Unavailable, "node is unreachable"),
			expected: RotationFailureReasonNodeUnreachable,
		},
		{
			name:     "permission denied",
			err:      status.Error(codes.PermissionDenied, "permission denied"),
			expected: RotationFailureReasonPermissionDenied,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := spiretest.TempDir(t)
			km := fakeagentkeymanager.New(t, dir)
			clk := clock.NewMock(t)

			entries := regEntriesAsMap(makeBatchNewX509SVIDEntries("resp1", "resp2"))
			require.Contains(t, entries, failingEntryID)

			api := newMockAPI(t, &mockAPIConfig{
				km: km,
				getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
					return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
				},
				batchNewX509SVID: func(h *mockAPI, _ int32, req *svidv1.BatchNewX509SVIDRequest) (*svidv1.BatchNewX509SVIDResponse, error) {
					resp := new(svidv1.BatchNewX509SVIDResponse)
					for _, param := range req.Params {
						if param.EntryId == failingEntryID {
							resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
								Status: commonapi.CreateStatus(status.Code(tt.err), status.Convert(tt.err).Message()),
							})
							continue
						}

						entry, ok := entries[param.EntryId]
						if !ok {
							resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
								Status: commonapi.CreateStatus(codes.NotFound, "entry not found"),
							})
							continue
						}
						svid := h.newSVIDFromCSR(spiffeid.RequireFromString(entry.SpiffeId), param.Csr)
						resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
							Status: commonapi.OK(),
							Svid: &types.X509SVID{
								CertChain: x509util.RawCertsFromCertificates(svid),
								ExpiresAt: svid[0].NotAfter.Unix(),
							},
						})
					}
					return resp, nil
				},
				svidTTL: 200,
				clk:     clk,
			})

			baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
			cat := fakeagentcatalog.New()
			cat.SetKeyManager(km)

			m := newManager(&Config{
				ServerAddr:       api.addr,
				SVID:             baseSVID,
				SVIDKey:          baseSVIDKey,
				Log:              testLogger,
				TrustDomain:      trustDomain,
				Storage:          openStorage(t, dir),
				Bundle:           api.bundle,
				Metrics:          &telemetry.Blackhole{},
				Clk:              clk,
				Catalog:          cat,
				WorkloadKeyType:  workloadkey.ECP256,
				SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
				RotationStrategy: rotationutil.NewRotationStrategy(0),
			})

			require.NoError(t, m.Initialize(context.Background()))
			require.Equal(t, 2, m.CountX509SVIDs(), "healthy entries must still rotate")
			require.Equal(t, int32(2), api.batchNewX509SVIDCount.Load(),
				"the failed entry must be retried individually")

			failures := m.GetSVIDRotationFailures()
			require.Len(t, failures, 1)
			assert.Equal(t, failingEntryID, failures[0].EntryID)
			assert.Equal(t, tt.expected, failures[0].Reason)
			assert.Error(t, failures[0].Err)

			// Healthy entries must have X509-SVIDs in the cache while the
			// failed entry remains stale for the next synchronization.
			require.Len(t, m.x509Cache.Identities(), 2)
			stale := m.x509Cache.GetStaleEntries()
			require.Len(t, stale, 1)
			assert.Equal(t, failingEntryID, stale[0].Entry.EntryId)
		})
	}
}

func TestClassifyRotationFailure(t *testing.T) {
	for _, tt := range []struct {
		err      error
		expected RotationFailureReason
	}{
		{err: status.Error(codes.Unavailable, "workload attestation failed"), expected: RotationFailureReasonAttestation},
		{err: status.Error(codes.Unauthenticated, "invalid proof"), expected: RotationFailureReasonAttestation},
		{err: status.Error(codes.Unavailable, "dial tcp: connection refused"), expected: RotationFailureReasonNodeUnreachable},
		{err: status.Error(codes.DeadlineExceeded, "context deadline exceeded"), expected: RotationFailureReasonNodeUnreachable},
		{err: status.Error(codes.PermissionDenied, "permission denied"), expected: RotationFailureReasonPermissionDenied},
		{err: status.Error(codes.NotFound, "entry not found"), expected: RotationFailureReasonEntryNotFound},
		{err: status.Error(codes.InvalidArgument, "malformed CSR"), expected: RotationFailureReasonInvalidRequest},
		{err: status.Error(codes.Internal, "failed to sign X509-SVID"), expected: RotationFailureReasonServerError},
		{err: status.Error(codes.Unknown, "node unreachable"), expected: RotationFailureReasonNodeUnreachable},
	} {
		assert.Equal(t, tt.expected, ClassifyRotationFailure(tt.err), tt.err.Error())
	}
}

func TestX509SVIDRotationBatchFailureIsIsolated(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)
	clk := clock.NewMock(t)

	const failingEntryID = "0002"
	entries := regEntriesAsMap(makeBatchNewX509SVIDEntries("resp1", "resp2"))

	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVID: func(h *mockAPI, _ int32, req *svidv1.BatchNewX509SVIDRequest) (*svidv1.BatchNewX509SVIDResponse, error) {
			// Simulate a server that aborts the whole batch when the bad
			// entry is present. The agent must fall back to individual
			// requests to isolate the failure.
			if len(req.Params) > 1 {
				return nil, status.Error(codes.Unavailable, "workload attestation failed")
			}

			param := req.Params[0]
			if param.EntryId == failingEntryID {
				resp := new(svidv1.BatchNewX509SVIDResponse)
				resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
					Status: commonapi.CreateStatus(codes.Unavailable, "workload attestation failed"),
				})
				return resp, nil
			}

			entry, ok := entries[param.EntryId]
			if !ok {
				return nil, status.Error(codes.NotFound, "entry not found")
			}
			svid := h.newSVIDFromCSR(spiffeid.RequireFromString(entry.SpiffeId), param.Csr)
			resp := new(svidv1.BatchNewX509SVIDResponse)
			resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
				Status: commonapi.OK(),
				Svid: &types.X509SVID{
					CertChain: x509util.RawCertsFromCertificates(svid),
					ExpiresAt: svid[0].NotAfter.Unix(),
				},
			})
			return resp, nil
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	m := newManager(&Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	})

	require.NoError(t, m.Initialize(context.Background()))
	require.Equal(t, 2, m.CountX509SVIDs(), "healthy entries must rotate after batch failure")
	require.Len(t, m.GetSVIDRotationFailures(), 1)
	assert.Equal(t, failingEntryID, m.GetSVIDRotationFailures()[0].EntryID)
	assert.Equal(t, RotationFailureReasonAttestation, m.GetSVIDRotationFailures()[0].Reason)
}
