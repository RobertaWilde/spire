package client

import (
	"context"
	"testing"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestNewX509SVIDsWithResultsReportsPerEntryFailures(t *testing.T) {
	sClient, tc := createClient(t)
	tc.svidServer.x509SVIDs = map[string]*types.X509SVID{
		"healthy": {
			CertChain: [][]byte{{1, 2, 3}},
			ExpiresAt: 1234,
		},
	}

	results, err := sClient.NewX509SVIDsWithResults(context.Background(), map[string][]byte{
		"healthy": {1, 2, 3},
		"failed":  {1, 2, 3},
	})
	require.NoError(t, err)
	require.Len(t, results, 2)

	require.NotNil(t, results["healthy"].SVID)
	assert.Equal(t, int64(1234), results["healthy"].SVID.ExpiresAt)

	require.Error(t, results["failed"].Err)
	assert.Equal(t, codes.NotFound, status.Code(results["failed"].Err))
}
