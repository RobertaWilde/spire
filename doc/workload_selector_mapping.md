# Workload Selector to Service Account Mapping Enforcement

This document describes the optional selector-to-service-account-to-trust-domain
mapping table and the issuance-time validation added to the SPIRE Server.

## Problem

A workload is identified by the selectors its attestation produces (for
Kubernetes, `k8s:ns:<namespace>` and `k8s:sa:<service-account>`). A
registration entry then names the SPIFFE identity (`spiffe://<trust
domain>/ns/<namespace>/sa/<service-account>`) that should be minted for a
workload matching the entry's selectors.

Without an additional server-side check, the certificate subject and the
workload's attested coordinates can diverge: an entry can carry broad or empty
selectors, a selector rule can cross a namespace boundary, or overlapping rules
can map one workload to several accounts. In those cases a workload can be
issued an identity (certificate subject) that does not correspond to the
service account it actually attested.

This feature adds an explicit, operator-owned mapping table and a gate that
computes the selector intersection and verifies the resolved identity before
the server CA signs any workload SVID.

## The table

The structural artifact is the mapping table implemented in
`pkg/server/workloadmapping/table.go`. Each row is one
`Selector -> ServiceAccount -> TrustDomain` binding:

- `selectors`: the conjunction of selector constraints the workload must
  attest for the row to apply. The row's selector set must be a subset of the
  workload's attested selector set. A row with no selectors is rejected at load
  time because it would match every workload.
- `namespace` and `service_account`: the Kubernetes coordinates the binding
  authorizes. They must agree with any `k8s:ns:` / `k8s:sa:` selectors carried
  by the row itself.
- `trust_domain`: the trust domain the issued SPIFFE ID belongs to.

The table is loaded from a JSON file (schema in
`conf/server/workload_mappings.example.json`):

```json
{
  "version": 1,
  "bindings": [
    {
      "id": "payments-api",
      "selectors": [
        { "type": "k8s", "value": "ns:payments" },
        { "type": "k8s", "value": "sa:payments-api" },
        { "type": "app", "value": "payments" }
      ],
      "namespace": "payments",
      "service_account": "payments-api",
      "trust_domain": "example.org"
    }
  ]
}
```

Enable it in the server configuration:

```hcl
server {
    trust_domain = "example.org"
    workload_mapping_file = "./conf/server/workload_mappings.json"
}
```

An unset or empty `workload_mapping_file` leaves the guard disabled and preserves
the default SPIRE issuance behavior. A configured file that cannot be read or
contains an invalid row prevents server startup.

## Intersection and decision

`Table.Resolve` in `pkg/server/workloadmapping/table.go` performs the check in
this order:

1. Empty workload selector set -> `EMPTY_SELECTORS` rejection.
2. Intersect the attested selectors with the table via an inverted index
   (`bySelector`) and a per-row hit counter. A row matches when every one of
   its required selectors is present. No match -> `NO_MAPPING`.
3. Namespace boundary: an attested `k8s:ns:<ns>` must equal the matched row's
   `namespace`; otherwise `NAMESPACE_BOUNDARY`. A row that pins a different
   namespace simply fails the intersection and yields `NO_MAPPING`.
4. Service account consistency: an attested `k8s:sa:<sa>` must equal the
   row's `service_account`; otherwise `SERVICE_ACCOUNT_MISMATCH`.
5. Uniqueness: if the matching rows authorize more than one distinct
   `(trust domain, namespace, service account)` identity, the decision is
   `AMBIGUOUS_MAPPING` and the server refuses to choose. Duplicate rows that
   authorize the same identity are collapsed.

The `Guard` in `pkg/server/workloadmapping/guard.go` then compares the resolved
identity with the registration entry's SPIFFE subject:

- trust domain mismatch -> `TRUST_DOMAIN_MISMATCH`;
- subject path not shaped as `/ns/<ns>/sa/<sa>`, or either coordinate differs
  -> `SUBJECT_MISMATCH`.

Every failure is a typed `*Violation` with a stable `Code` and the conflicting
expected/actual coordinates.

## Rejection path in issuance

The SVID service defines the optional `IssuanceGuard` interface in
`pkg/server/api/svid/v1/service.go`. The guard is invoked after the CSR and
entry are validated and the SPIFFE ID is parsed, but immediately before the CA
signs:

- `BatchNewX509SVID` and `BatchNewWITSVID` return a per-result
  `PermissionDenied` status with no SVID for the rejected entry; other entries
  in the same batch are still processed.
- `NewJWTSVID` returns a `PermissionDenied` gRPC error before minting the JWT.

These are the registration-entry-driven RPCs used by the SPIRE Agent to obtain
workload SVIDs, so the entry's selectors are the selector claim the table is
checked against. The operator-only `MintX509SVID` RPC behind
`spire-server x509 mint` has no registration entry or selector claim and is
protected by the server's admin authorization middleware instead; it is not
part of this selector table.

The wiring lives in `pkg/server/endpoints/endpoints.go` and
`pkg/server/endpoints/config.go`; the configuration key flows through
`pkg/server/config.go`, `pkg/server/server.go` and the `spire-server run`
config in `cmd/spire-server/cli/run/run.go`.

## Concurrent updates

`Store` in `pkg/server/workloadmapping/store.go` holds an `atomic.Pointer[Table]`
snapshot. Readers take a lock-free snapshot; writers serialize on a mutex,
build a fresh immutable table and swap it atomically. A failed
`ReplaceAll`/`UpsertRow` validates first and leaves the previous snapshot and
version untouched. `UpsertRow`/`DeleteRow` provide copy-on-write incremental
updates keyed by row `id`. The concurrency boundary is exercised by
`TestStoreConcurrentUpdatesAndReads`, which runs writers and readers
concurrently and passes under `go test -race`.

## Performance

Matching is index-driven and scales with the selectors present and their
posting lists, not with a full scan of every row. The gate test
`TestResolve_100kDistinctSelectorsUnder500ms` and
`TestResolve_100kSharedPostingUnder500ms` build 100,000-row tables (including a
100k-entry shared posting list) and assert that `Resolve` completes under
500 ms. On the reference machine the measured `Resolve` latency is about
1 ms for 100,000 distinct selectors and about 0.8 ms for the shared-posting
worst case; the benchmarks report roughly 0.3 ms per match. Building the
100k-row index is a one-time cost of roughly 30 ms.

Run the gate and benchmarks with:

```bash
go test ./pkg/server/workloadmapping/... -run 'TestResolve_100k' -v
go test ./pkg/server/workloadmapping/... -run '^$' -bench 'BenchmarkResolve_100k|BenchmarkMatch_100k' -benchtime=200x
go test -race ./pkg/server/workloadmapping/...
```

## Tests

- `pkg/server/workloadmapping/table_test.go`: intersection, empty selectors,
  cross-namespace, multiple-account ambiguity, duplicate identities, happy path.
- `pkg/server/workloadmapping/guard_test.go`: issuance subject/trust-domain
  checks and the shipped example file.
- `pkg/server/workloadmapping/store_test.go`: update atomicity, upsert/delete
  and concurrent updates.
- `pkg/server/workloadmapping/perf_test.go`: the 100k/500 ms gate and benchmarks.
- `pkg/server/api/svid/v1/workload_mapping_guard_test.go`: end-to-end gRPC
  issuance tests with the real guard, including the rejection status/error
  and the nil-guard default behavior.
