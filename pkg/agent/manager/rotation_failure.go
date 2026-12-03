package manager

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// RotationFailureReason classifies why rotation failed for a workload entry.
type RotationFailureReason string

// FailureReason is an alias for RotationFailureReason.
type FailureReason = RotationFailureReason

const (
	// RotationFailureReasonAttestation indicates that the workload or its
	// registration entry could not be attested.
	RotationFailureReasonAttestation RotationFailureReason = "attestation_failed"
	// RotationFailureReasonNodeUnreachable indicates that the SPIRE server or
	// an attestation service could not be reached.
	RotationFailureReasonNodeUnreachable RotationFailureReason = "node_unreachable"
	// RotationFailureReasonPermissionDenied indicates that the agent is not
	// authorized to rotate the SVID for the entry.
	RotationFailureReasonPermissionDenied RotationFailureReason = "permission_denied"
	// RotationFailureReasonEntryNotFound indicates that the entry no longer
	// exists or is not authorized for the agent.
	RotationFailureReasonEntryNotFound RotationFailureReason = "entry_not_found"
	// RotationFailureReasonInvalidRequest indicates that the CSR, entry, or
	// response is malformed or otherwise invalid.
	RotationFailureReasonInvalidRequest RotationFailureReason = "invalid_request"
	// RotationFailureReasonServerError indicates an internal server-side
	// failure while minting the SVID.
	RotationFailureReasonServerError RotationFailureReason = "server_error"
	// RotationFailureReasonUnknown indicates the failure could not be
	// classified.
	RotationFailureReasonUnknown RotationFailureReason = "unknown"
)

const (
	FailureReasonAttestation      = RotationFailureReasonAttestation
	FailureReasonNodeUnreachable  = RotationFailureReasonNodeUnreachable
	FailureReasonPermissionDenied = RotationFailureReasonPermissionDenied
	FailureReasonEntryNotFound    = RotationFailureReasonEntryNotFound
	FailureReasonInvalidRequest   = RotationFailureReasonInvalidRequest
	FailureReasonServerError      = RotationFailureReasonServerError
	FailureReasonUnknown          = RotationFailureReasonUnknown
)

const (
	RotationFailureAttestation      = RotationFailureReasonAttestation
	RotationFailureNodeUnreachable  = RotationFailureReasonNodeUnreachable
	RotationFailurePermissionDenied = RotationFailureReasonPermissionDenied
)

// SVIDRotationFailure describes a workload entry whose SVID could not be
// rotated. Entries are isolated from one another, so a failure for one entry
// does not prevent the remaining entries from rotating.
type SVIDRotationFailure struct {
	EntryID    string
	SPIFFEID   string
	Reason     RotationFailureReason
	StatusCode codes.Code
	Retryable  bool
	Err        error
	Attempts   int
	FirstError time.Time
	LastError  time.Time
}

// RotationFailure is an alias for SVIDRotationFailure.
type RotationFailure = SVIDRotationFailure

// Error implements the error interface so a failure can be logged or returned
// without losing its classification.
func (f SVIDRotationFailure) Error() string {
	message := fmt.Sprintf("SVID rotation failed for entry %q (%s): %s", f.EntryID, f.Reason, f.Err)
	if f.SPIFFEID != "" {
		message = fmt.Sprintf("SVID rotation failed for entry %q with SPIFFE ID %q (%s): %s", f.EntryID, f.SPIFFEID, f.Reason, f.Err)
	}
	return message
}

// Unwrap returns the underlying rotation error.
func (f SVIDRotationFailure) Unwrap() error {
	return f.Err
}

// RotationFailureReporter exposes the most recent rotation failure for each
// workload entry. It is implemented by Manager, but kept as a separate
// interface so existing Manager implementations remain compatible.
type RotationFailureReporter interface {
	GetSVIDRotationFailures() []SVIDRotationFailure
}

// SVIDRotationFailures returns the current SVID rotation failures from a
// Manager that supports failure reporting.
func SVIDRotationFailures(m Manager) []SVIDRotationFailure {
	reporter, ok := m.(RotationFailureReporter)
	if !ok {
		return nil
	}
	return reporter.GetSVIDRotationFailures()
}

// ClassifyRotationFailure returns the reason bucket for an SVID rotation
// failure. Error messages are inspected first for SPIRE-specific failures such
// as workload attestation, then gRPC status codes are used.
func ClassifyRotationFailure(err error) RotationFailureReason {
	if err == nil {
		return RotationFailureReasonUnknown
	}

	code := status.Code(err)
	message := strings.ToLower(err.Error())

	// Messages are checked before most status codes because SPIRE reports
	// workload attestation failures with a variety of codes (for example,
	// Unavailable from the Workload API and Unauthenticated from the Broker
	// API).
	switch {
	case code == codes.PermissionDenied:
		return RotationFailureReasonPermissionDenied
	case containsAny(message, "attest", "proof of possession", "proof of residency"):
		return RotationFailureReasonAttestation
	case code == codes.Unauthenticated:
		return RotationFailureReasonAttestation
	case containsAny(message, "permission denied", "access denied", "not authorized", "unauthorized", "forbidden", "permission"):
		return RotationFailureReasonPermissionDenied
	case containsAny(message, "unreachable", "unavailable", "connection refused", "connection reset", "no such host", "network is unreachable", "i/o timeout", "timeout", "deadline exceeded", "dial tcp"):
		return RotationFailureReasonNodeUnreachable
	case code == codes.Unavailable, code == codes.DeadlineExceeded, code == codes.ResourceExhausted:
		return RotationFailureReasonNodeUnreachable
	case code == codes.NotFound, containsAny(message, "not found", "no such entry", "entry not found"):
		return RotationFailureReasonEntryNotFound
	case code == codes.InvalidArgument, code == codes.FailedPrecondition, code == codes.Unimplemented:
		return RotationFailureReasonInvalidRequest
	case containsAny(message, "malformed", "invalid", "bad csr", "missing csr", "missing entry"):
		return RotationFailureReasonInvalidRequest
	case code == codes.Internal, code == codes.DataLoss:
		return RotationFailureReasonServerError
	case containsAny(message, "internal", "server error", "failed to sign"):
		return RotationFailureReasonServerError
	default:
		return RotationFailureReasonUnknown
	}
}

func isRetryableRotationFailure(err error) bool {
	switch ClassifyRotationFailure(err) {
	case RotationFailureReasonAttestation, RotationFailureReasonPermissionDenied,
		RotationFailureReasonEntryNotFound, RotationFailureReasonInvalidRequest:
		return false
	default:
		return true
	}
}

func containsAny(s string, substrs ...string) bool {
	for _, substr := range substrs {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

func (m *manager) GetSVIDRotationFailures() []SVIDRotationFailure {
	m.mtx.RLock()
	defer m.mtx.RUnlock()

	failures := make([]SVIDRotationFailure, 0, len(m.rotationFailures))
	for _, failure := range m.rotationFailures {
		failures = append(failures, failure)
	}
	sort.Slice(failures, func(i, j int) bool {
		return failures[i].EntryID < failures[j].EntryID
	})
	return failures
}

// GetRotationFailures is an alias for GetSVIDRotationFailures.
func (m *manager) GetRotationFailures() []SVIDRotationFailure {
	return m.GetSVIDRotationFailures()
}

func (m *manager) clearRotationFailures(svids map[string]*cache.X509SVID) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for entryID := range svids {
		delete(m.rotationFailures, entryID)
	}
}

func (m *manager) setRotationFailures(log logrus.FieldLogger, failures []x509SVIDFetchFailure) {
	now := m.clk.Now()

	m.mtx.Lock()
	if m.rotationFailures == nil {
		m.rotationFailures = make(map[string]SVIDRotationFailure)
	}
	for _, failure := range failures {
		entryID := failure.Request.EntryID
		previous := m.rotationFailures[entryID]
		firstError := now
		if !previous.FirstError.IsZero() {
			firstError = previous.FirstError
		}

		record := SVIDRotationFailure{
			EntryID:    entryID,
			SPIFFEID:   failure.Request.SpiffeID,
			Reason:     ClassifyRotationFailure(failure.Err),
			StatusCode: status.Code(failure.Err),
			Retryable:  isRetryableRotationFailure(failure.Err),
			Err:        failure.Err,
			Attempts:   previous.Attempts + 1,
			FirstError: firstError,
			LastError:  now,
		}
		m.rotationFailures[entryID] = record
	}
	m.mtx.Unlock()

	logRotationFailures(log, failures)
}

func logRotationFailures(log logrus.FieldLogger, failures []x509SVIDFetchFailure) {
	if len(failures) == 0 {
		return
	}

	orderedFailures := append([]x509SVIDFetchFailure(nil), failures...)
	sort.Slice(orderedFailures, func(i, j int) bool {
		return orderedFailures[i].Request.EntryID < orderedFailures[j].Request.EntryID
	})

	reasons := make([]string, 0, len(failures))
	for _, failure := range orderedFailures {
		reason := ClassifyRotationFailure(failure.Err)
		reasons = append(reasons, fmt.Sprintf("%s(%s)", failure.Request.EntryID, reason))
		log.WithFields(logrus.Fields{
			telemetry.RegistrationID: failure.Request.EntryID,
			telemetry.SPIFFEID:       failure.Request.SpiffeID,
			telemetry.Reason:         string(reason),
			telemetry.StatusCode:     status.Code(failure.Err).String(),
			"failure_reason":         string(reason),
			"retryable":              isRetryableRotationFailure(failure.Err),
		}).WithError(failure.Err).Warn("Workload SVID rotation failed")
	}

	log.WithFields(logrus.Fields{
		telemetry.Failures: strings.Join(reasons, ", "),
	}).Warn("Workload SVID rotation completed with failures")
}
