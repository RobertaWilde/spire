package workloadmapping

import (
	"context"
	"fmt"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
)

// Guard is the issuance-time enforcement hook. It is wired into the SVID
// service as the optional IssuanceGuard: the service calls
// AuthorizeWorkloadIssuance immediately before the CA signs an SVID.
//
// The guard computes the selector intersection against the table, resolves the
// unique authorized (trust domain, namespace, service account) identity, and
// verifies that the registration entry's SPIFFE subject is exactly that
// identity. Any empty selector set, boundary crossing, ambiguity or subject
// mismatch returns a *Violation and the caller must reject the issuance.
type Guard struct {
	store *Store
}

// NewGuard creates a Guard backed by the given store.
func NewGuard(store *Store) *Guard {
	if store == nil {
		store = NewStore()
	}
	return &Guard{store: store}
}

// Store returns the backing store (used by operators/tests to update the
// table concurrently).
func (g *Guard) Store() *Store {
	if g == nil {
		return nil
	}
	return g.store
}

// AuthorizeWorkloadIssuance checks the selector claim and the requested SPIFFE
// subject against the mapping table. Its signature matches the
// svid.IssuanceGuard interface used by the SVID service.
func (g *Guard) AuthorizeWorkloadIssuance(_ context.Context, protoSelectors []*types.Selector, subject *types.SPIFFEID) error {
	if g == nil || g.store == nil {
		return &Violation{Code: CodeNoMapping, Message: "mapping guard is not initialized"}
	}
	selectors := SelectorsFromProto(protoSelectors)
	resolution, err := g.store.Snapshot().Resolve(selectors)
	if err != nil {
		return err
	}
	if subject == nil {
		return &Violation{
			Code:    CodeSubjectMismatch,
			Message: "registration entry has no SPIFFE ID; cannot verify mapped identity",
		}
	}

	authorized := resolution.Identity
	if subject.TrustDomain != authorized.TrustDomain {
		return &Violation{
			Code:     CodeTrustDomainMismatch,
			Expected: authorized.TrustDomain,
			Actual:   subject.TrustDomain,
			Message: fmt.Sprintf("certificate trust domain %q does not match mapping trust domain %q",
				subject.TrustDomain, authorized.TrustDomain),
		}
	}
	namespace, account, ok := ParseServiceAccountPath(subject.Path)
	if !ok || namespace != authorized.Namespace || account != authorized.ServiceAccount {
		return &Violation{
			Code:     CodeSubjectMismatch,
			Expected: authorized.SPIFFEID(),
			Actual:   subjectString(subject),
			Message: fmt.Sprintf("certificate subject %s does not match the selector-mapped identity %s",
				subjectString(subject), authorized.SPIFFEID()),
		}
	}
	return nil
}

func subjectString(subject *types.SPIFFEID) string {
	if subject == nil {
		return "<nil>"
	}
	return "spiffe://" + subject.TrustDomain + subject.Path
}
