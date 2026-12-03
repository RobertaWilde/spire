package manager

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/agent/workloadkey"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	telemetry_agent "github.com/spiffe/spire/pkg/common/telemetry/agent"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/proto/spire/common"
)

type csrRequest struct {
	EntryID              string
	SpiffeID             string
	CurrentSVIDExpiresAt time.Time
}

// taintedAuthorities carries the tainted authority key IDs reported by the
// server. They drive SVID rotation but are not part of the cache's entry
// state, so they are kept out of cache.UpdateEntries.
type taintedAuthorities struct {
	X509 []string
	JWT  map[string]struct{}
}

// Implemented by both the LRU cache and the store cache as the common
// interface for updating cached X509-SVIDs.
type x509SVIDCache interface {
	// UpdateEntries updates entries on cache
	UpdateEntries(update *cache.UpdateEntries, checkSVID func(*common.RegistrationEntry, *common.RegistrationEntry, *cache.X509SVID) bool)

	// UpdateX509SVIDs updates SVIDs on provided records
	UpdateX509SVIDs(update map[string]*cache.X509SVID)

	// GetStaleEntries gets a list of records that need update SVIDs
	GetStaleEntries() []*cache.StaleEntry
}

func (m *manager) syncX509SVIDs(ctx context.Context) error {
	m.x509Cache.SyncSVIDsWithSubscribers()
	return m.updateX509SVIDs(ctx, m.c.Log.WithField(telemetry.CacheType, telemetry_agent.CacheTypeWorkload), m.x509Cache)
}

func (m *manager) syncWITSVIDs(ctx context.Context) error {
	if m.witCache == nil {
		return ErrWITSVIDsDisabled
	}
	m.witCache.SyncSVIDsWithSubscribers()
	return m.updateWITSVIDs(ctx, m.c.Log.WithField(telemetry.CacheType, telemetry_agent.CacheTypeWorkload).WithField(telemetry.SVIDType, telemetry_agent.SVIDTypeWIT))
}

// processTaintedAuthorities verifies if a new authority is tainted and forces rotation in all caches if required.
func (m *manager) processTaintedAuthorities(ctx context.Context, bundle *spiffebundle.Bundle, tainted *taintedAuthorities) error {
	newTaintedX509Authorities := getNewItemsFromSlice(m.processedTaintedX509Authorities, tainted.X509)
	if len(newTaintedX509Authorities) > 0 {
		m.c.Log.WithField(telemetry.SubjectKeyIDs, strings.Join(newTaintedX509Authorities, ",")).
			Debug("New tainted X.509 authorities found")

		taintedX509Authorities, err := bundleutil.FindX509Authorities(bundle, newTaintedX509Authorities)
		if err != nil {
			return fmt.Errorf("failed to search X.509 authorities: %w", err)
		}

		// Taint all regular X.509 SVIDs
		m.x509Cache.TaintX509SVIDs(ctx, taintedX509Authorities)

		// Taint all SVIDStore SVIDs
		m.svidStoreCache.TaintX509SVIDs(ctx, taintedX509Authorities)

		// Notify rotator about new tainted authorities
		if err := m.svid.NotifyTaintedAuthorities(taintedX509Authorities); err != nil {
			return err
		}

		for _, subjectKeyID := range newTaintedX509Authorities {
			m.processedTaintedX509Authorities[subjectKeyID] = struct{}{}
		}
	}

	newTaintedJWTAuthorities := getNewItemsFromMap(m.processedTaintedJWTAuthorities, tainted.JWT)
	if len(newTaintedJWTAuthorities) > 0 {
		m.c.Log.WithField(telemetry.JWTAuthorityKeyIDs, strings.Join(newTaintedJWTAuthorities, ",")).
			Debug("New tainted JWT authorities found")

		// Taint JWT-SVIDs in the cache
		m.jwtCache.TaintJWTSVIDs(ctx, tainted.JWT)

		for _, subjectKeyID := range newTaintedJWTAuthorities {
			m.processedTaintedJWTAuthorities[subjectKeyID] = struct{}{}
		}
	}

	return nil
}

// synchronize fetches the authorized entries from the server, updates the
// caches, and fetches missing/expiring X509-SVIDs.
func (m *manager) synchronize(ctx context.Context) (err error) {
	cacheUpdate, storeUpdate, tainted, err := m.fetchEntries(ctx)
	if err != nil {
		return err
	}

	// Update the shared bundle cache as soon as the latest bundles are
	// available. This keeps bundle consumers (rotator, broker, bundle
	// observer) in sync even if a later step (e.g. SVID fetching) fails, and
	// avoids a stale bundle view relative to the workload cache, which is
	// updated by updateX509SVIDCache below.
	m.bundleCache.Update(cacheUpdate.Bundles)

	// Process all tainted authorities. The bundle is shared between both caches using regular cache data.
	var errs []error
	errs = append(errs, m.processTaintedAuthorities(ctx, cacheUpdate.Bundles[m.c.TrustDomain], tainted))
	errs = append(errs, m.updateX509SVIDCache(ctx, cacheUpdate, m.c.Log.WithField(telemetry.CacheType, telemetry_agent.CacheTypeWorkload), "", m.x509Cache))
	errs = append(errs, m.updateX509SVIDCache(ctx, storeUpdate, m.c.Log.WithField(telemetry.CacheType, telemetry_agent.CacheTypeSVIDStore), telemetry_agent.CacheTypeSVIDStore, m.svidStoreCache))
	if m.witCache != nil {
		m.updateWITSVIDCacheEntries(cacheUpdate, m.c.Log.WithField(telemetry.CacheType, telemetry_agent.CacheTypeWorkload).WithField(telemetry.SVIDType, telemetry_agent.SVIDTypeWIT))
	}

	if err := errors.Join(errs...); err != nil {
		return err
	}

	// Set last success sync
	m.setLastSync()
	return nil
}

func (m *manager) updateX509SVIDCache(ctx context.Context, update *cache.UpdateEntries, log logrus.FieldLogger, cacheType string, c x509SVIDCache) error {
	// update the cache and build a list of CSRs that need to be processed
	// in this interval.
	//
	// the values in `update` now belong to the cache. DO NOT MODIFY.
	var expiring int
	var outdated int
	// Serialize with in-flight signings so an SVID minted for a previous
	// entry revision cannot be stored after the entry is updated.
	m.updateSVIDMu.Lock()
	c.UpdateEntries(update, func(existingEntry, newEntry *common.RegistrationEntry, svid *cache.X509SVID) bool {
		switch {
		case svid == nil:
			// no SVID
		case len(svid.Chain) == 0:
			// SVID has an empty chain. this is not expected to happen.
			log.WithFields(logrus.Fields{
				telemetry.RegistrationID: newEntry.EntryId,
				telemetry.SPIFFEID:       newEntry.SpiffeId,
			}).Warn("cached X509 SVID is empty")
		case m.c.RotationStrategy.ShouldRotateX509(m.c.Clk.Now(), svid.Chain[0]):
			expiring++
		case existingEntry != nil && existingEntry.RevisionNumber != newEntry.RevisionNumber:
			// Registration entry has been updated
			outdated++
		default:
			// SVID is good
			return false
		}

		return true
	})
	m.updateSVIDMu.Unlock()

	// TODO: this values are not real, we may remove
	if expiring > 0 {
		telemetry_agent.AddCacheManagerExpiredSVIDsSample(m.c.Metrics, cacheType, telemetry_agent.SVIDTypeX509, float32(expiring))
		log.WithField(telemetry.ExpiringSVIDs, expiring).Debug("Updating expiring SVIDs in cache")
	}
	if outdated > 0 {
		telemetry_agent.AddCacheManagerOutdatedSVIDsSample(m.c.Metrics, cacheType, telemetry_agent.SVIDTypeX509, float32(outdated))
		log.WithField(telemetry.OutdatedSVIDs, outdated).Debug("Updating SVIDs with outdated attributes in cache")
	}

	return m.updateX509SVIDs(ctx, log, c)
}

func (m *manager) updateX509SVIDs(ctx context.Context, log logrus.FieldLogger, c x509SVIDCache) error {
	m.updateSVIDMu.Lock()
	defer m.updateSVIDMu.Unlock()

	staleEntries := c.GetStaleEntries()
	if len(staleEntries) == 0 {
		return nil
	}

	var csrs []csrRequest
	sizeLimit := m.csrSizeLimitedBackoff.NextBackOff()
	log.WithFields(logrus.Fields{
		telemetry.Count: len(staleEntries),
		telemetry.Limit: sizeLimit,
	}).Debug("Renewing stale entries")

	for _, entry := range staleEntries {
		// we've exceeded the CSR limit, don't make any more CSRs
		if len(csrs) >= sizeLimit {
			break
		}

		csrs = append(csrs, csrRequest{
			EntryID:              entry.Entry.EntryId,
			SpiffeID:             entry.Entry.SpiffeId,
			CurrentSVIDExpiresAt: entry.SVIDExpiresAt,
		})
	}
	if len(csrs) == 0 {
		return nil
	}

	result, err := m.fetchX509SVIDs(ctx, csrs)
	if err != nil {
		// A batch-level failure can still be caused by a single bad entry.
		// Fall back to individual requests so healthy entries can rotate.
		retried := m.retryFailedX509SVIDs(ctx, failuresForRequests(csrs, err))
		if len(retried.SVIDs) > 0 {
			// the values in `retried.SVIDs` now belong to the cache. DO NOT MODIFY.
			c.UpdateX509SVIDs(retried.SVIDs)
			m.clearRotationFailures(retried.SVIDs)
			m.setRotationFailures(log, retried.Failures)
			return nil
		}

		m.setRotationFailures(log, retried.Failures)
		return err
	}

	// Update successful SVIDs immediately. Failed entries remain stale in the
	// cache and are retried individually below.
	if len(result.SVIDs) > 0 {
		// the values in `result.SVIDs` now belong to the cache. DO NOT MODIFY.
		c.UpdateX509SVIDs(result.SVIDs)
		m.clearRotationFailures(result.SVIDs)
	}

	retried := m.retryFailedX509SVIDs(ctx, result.Failures)
	if len(retried.SVIDs) > 0 {
		// the values in `retried.SVIDs` now belong to the cache. DO NOT MODIFY.
		c.UpdateX509SVIDs(retried.SVIDs)
		m.clearRotationFailures(retried.SVIDs)
	}
	m.setRotationFailures(log, retried.Failures)

	return nil
}

type x509SVIDFetchResult struct {
	SVIDs    map[string]*cache.X509SVID
	Failures []x509SVIDFetchFailure
}

type x509SVIDFetchFailure struct {
	Request csrRequest
	Err     error
}

func failuresForRequests(csrs []csrRequest, err error) []x509SVIDFetchFailure {
	failures := make([]x509SVIDFetchFailure, 0, len(csrs))
	for _, csr := range csrs {
		failures = append(failures, x509SVIDFetchFailure{
			Request: csr,
			Err:     err,
		})
	}
	return failures
}

// retryFailedX509SVIDs retries each failed entry with its own request. This
// prevents one entry from affecting the others and produces an independent
// status for every entry.
func (m *manager) retryFailedX509SVIDs(ctx context.Context, failures []x509SVIDFetchFailure) *x509SVIDFetchResult {
	result := &x509SVIDFetchResult{
		SVIDs: make(map[string]*cache.X509SVID),
	}
	if len(failures) == 0 {
		return result
	}

	finalFailures := make(map[string]x509SVIDFetchFailure, len(failures))
	for _, failure := range failures {
		entryID := failure.Request.EntryID
		retryResult, err := m.fetchX509SVIDs(ctx, []csrRequest{failure.Request})
		switch {
		case err != nil:
			finalFailures[entryID] = x509SVIDFetchFailure{
				Request: failure.Request,
				Err:     err,
			}
		case retryResult.SVIDs[entryID] != nil:
			result.SVIDs[entryID] = retryResult.SVIDs[entryID]
			delete(finalFailures, entryID)
		case len(retryResult.Failures) > 0:
			finalFailures[entryID] = retryResult.Failures[0]
		default:
			finalFailures[entryID] = x509SVIDFetchFailure{
				Request: failure.Request,
				Err:     errors.New("server returned no result during SVID rotation retry"),
			}
		}
	}

	for _, failure := range finalFailures {
		result.Failures = append(result.Failures, failure)
	}
	return result
}

func (m *manager) updateWITSVIDCacheEntries(update *cache.UpdateEntries, log logrus.FieldLogger) {
	// the values in `update` now belong to the cache. DO NOT MODIFY.
	var expiring int
	// See updateX509SVIDCache.
	m.updateSVIDMu.Lock()
	m.witCache.UpdateEntries(update, func(_, newEntry *common.RegistrationEntry, svid *cache.WITSVID) bool {
		switch {
		case svid == nil:
			// no SVID
		case rotationutil.WITSVIDExpiresSoon(svid.IssuedAt, svid.ExpiresOn, m.c.Clk.Now()):
			expiring++
		default:
			// SVID is good
			return false
		}

		return true
	})
	m.updateSVIDMu.Unlock()

	if expiring > 0 {
		telemetry_agent.AddCacheManagerExpiredSVIDsSample(m.c.Metrics, telemetry_agent.CacheTypeWorkload, telemetry_agent.SVIDTypeWIT, float32(expiring))
		log.WithField(telemetry.ExpiringSVIDs, expiring).Debug("Updating expiring SVIDs in cache")
	}
}

func (m *manager) updateWITSVIDs(ctx context.Context, log logrus.FieldLogger) error {
	m.updateSVIDMu.Lock()
	defer m.updateSVIDMu.Unlock()

	staleEntries := m.witCache.GetStaleEntries()
	if len(staleEntries) == 0 {
		return nil
	}

	sizeLimit := m.witSizeLimitedBackoff.NextBackOff()
	log.WithFields(logrus.Fields{
		telemetry.Count: len(staleEntries),
		telemetry.Limit: sizeLimit,
	}).Debug("Renewing stale entries")

	if len(staleEntries) > sizeLimit {
		staleEntries = staleEntries[:sizeLimit]
	}

	svids, err := m.fetchWITSVIDs(ctx, staleEntries)
	if err != nil {
		return err
	}
	// the values in `svids` now belong to the cache. DO NOT MODIFY.
	m.witCache.UpdateWITSVIDs(svids)
	return nil
}

func (m *manager) fetchWITSVIDs(ctx context.Context, staleEntries []*cache.StaleEntry) (_ map[string]*cache.WITSVID, err error) {
	counter := telemetry_agent.StartManagerFetchSVIDsUpdatesCall(m.c.Metrics)
	defer counter.Done(&err)

	signingAlgorithm, err := m.c.WorkloadKeyType.SigningAlgorithm()
	if err != nil {
		return nil, err
	}

	privateKeys := make(map[string]crypto.Signer, len(staleEntries))
	publicKeys := make(map[string]crypto.PublicKey, len(staleEntries))
	for _, staleEntry := range staleEntries {
		entry := staleEntry.Entry
		log := m.c.Log.WithFields(logrus.Fields{
			telemetry.SPIFFEID:       entry.SpiffeId,
			telemetry.RegistrationID: entry.EntryId,
		})
		if staleEntry.SVIDExpiresAt.IsZero() {
			log.Info("Creating WIT-SVID")
		} else {
			log.WithField(telemetry.ExpiresAt, staleEntry.SVIDExpiresAt.Format(time.RFC3339)).Info("Renewing WIT-SVID")
		}

		privateKey, err := m.c.WorkloadKeyType.GenerateSigner()
		if err != nil {
			return nil, err
		}
		privateKeys[entry.EntryId] = privateKey
		publicKeys[entry.EntryId] = privateKey.Public()
	}

	svidsOut, err := m.client.NewWITSVIDs(ctx, publicKeys, signingAlgorithm)
	if err != nil {
		// Reduce the batch size for the next invocation
		m.witSizeLimitedBackoff.Failure()
		return nil, err
	}
	m.witSizeLimitedBackoff.Success()

	byEntryID := make(map[string]*cache.WITSVID, len(svidsOut))
	for entryID, svid := range svidsOut {
		privateKey, ok := privateKeys[entryID]
		if !ok {
			continue
		}

		byEntryID[entryID] = &cache.WITSVID{
			Token:      svid.Token,
			PrivateKey: privateKey,
			IssuedAt:   svid.IssuedAt,
			ExpiresOn:  svid.ExpiresAt,
		}
	}

	return byEntryID, nil
}

func (m *manager) fetchX509SVIDs(ctx context.Context, csrs []csrRequest) (_ *x509SVIDFetchResult, err error) {
	// Put all the CSRs in an array to make just one call with all the CSRs.
	counter := telemetry_agent.StartManagerFetchSVIDsUpdatesCall(m.c.Metrics)
	defer counter.Done(&err)
	defer func() {
		if err == nil {
			m.csrSizeLimitedBackoff.Success()
		}
	}()

	result := &x509SVIDFetchResult{
		SVIDs: make(map[string]*cache.X509SVID),
	}
	csrsIn := make(map[string][]byte)

	privateKeys := make(map[string]crypto.Signer, len(csrs))
	requests := make(map[string]csrRequest, len(csrs))
	for _, csr := range csrs {
		log := m.c.Log.WithFields(logrus.Fields{
			"spiffe_id": csr.SpiffeID,
			"entry_id":  csr.EntryID,
		})
		if !csr.CurrentSVIDExpiresAt.IsZero() {
			log = log.WithField("expires_at", csr.CurrentSVIDExpiresAt.Format(time.RFC3339))
		}

		// Since entryIDs are unique, this shouldn't happen. Log just in case
		if _, ok := privateKeys[csr.EntryID]; ok {
			log.Warnf("Ignoring duplicate X509-SVID renewal for entry ID: %q", csr.EntryID)
			continue
		}

		if csr.CurrentSVIDExpiresAt.IsZero() {
			log.Info("Creating X509-SVID")
		} else {
			log.Info("Renewing X509-SVID")
		}

		spiffeID, err := spiffeid.FromString(csr.SpiffeID)
		if err != nil {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: csr,
				Err:     fmt.Errorf("invalid SPIFFE ID for entry %q: %w", csr.EntryID, err),
			})
			continue
		}
		privateKey, csrBytes, err := newCSR(spiffeID, m.c.WorkloadKeyType)
		if err != nil {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: csr,
				Err:     fmt.Errorf("failed to create CSR for entry %q: %w", csr.EntryID, err),
			})
			continue
		}
		privateKeys[csr.EntryID] = privateKey
		csrsIn[csr.EntryID] = csrBytes
		requests[csr.EntryID] = csr
	}

	if len(csrsIn) == 0 {
		return result, nil
	}

	resultsOut, err := m.fetchX509SVIDResults(ctx, csrsIn)
	if err != nil {
		// Reduce csr size for next invocation
		m.csrSizeLimitedBackoff.Failure()
		return nil, err
	}

	for entryID, privateKey := range privateKeys {
		request := requests[entryID]
		svidResult, ok := resultsOut[entryID]
		if !ok {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: request,
				Err:     errors.New("server returned no result during SVID rotation"),
			})
			continue
		}
		if svidResult.Err != nil {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: request,
				Err:     svidResult.Err,
			})
			continue
		}
		if svidResult.SVID == nil {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: request,
				Err:     errors.New("server returned an empty SVID result"),
			})
			continue
		}

		chain, err := x509.ParseCertificates(svidResult.SVID.CertChain)
		if err != nil {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: request,
				Err:     fmt.Errorf("failed to parse X509-SVID for entry %q: %w", entryID, err),
			})
			continue
		}
		if len(chain) == 0 {
			result.Failures = append(result.Failures, x509SVIDFetchFailure{
				Request: request,
				Err:     fmt.Errorf("X509-SVID for entry %q has an empty certificate chain", entryID),
			})
			continue
		}

		svidLifetime := chain[0].NotAfter.Sub(chain[0].NotBefore)
		if m.c.RotationStrategy.ShouldFallbackX509DefaultRotation(svidLifetime) {
			log := m.c.Log.WithFields(logrus.Fields{
				"spiffe_id": request.SpiffeID,
				"entry_id":  entryID,
			})
			log.Warn("X509 SVID lifetime isn't long enough to guarantee the availability_target, falling back to the default rotation strategy")
		}

		result.SVIDs[entryID] = &cache.X509SVID{
			Chain:      chain,
			PrivateKey: privateKey,
		}
	}

	return result, nil
}

func (m *manager) fetchX509SVIDResults(ctx context.Context, csrsIn map[string][]byte) (map[string]*client.X509SVIDResult, error) {
	if batchClient, ok := m.client.(client.X509SVIDResultClient); ok {
		return batchClient.NewX509SVIDsWithResults(ctx, csrsIn)
	}

	// Keep compatibility with older or test clients that only implement the
	// original batch method. Per-entry failure details are not available in
	// that case, but successful entries can still be isolated.
	svidsOut, err := m.client.NewX509SVIDs(ctx, csrsIn)
	if err != nil {
		return nil, err
	}

	results := make(map[string]*client.X509SVIDResult, len(csrsIn))
	for entryID, svid := range svidsOut {
		results[entryID] = &client.X509SVIDResult{SVID: svid}
	}
	for entryID := range csrsIn {
		if _, ok := results[entryID]; !ok {
			results[entryID] = &client.X509SVIDResult{
				Err: errors.New("server returned no result during SVID rotation"),
			}
		}
	}
	return results, nil
}

// fetchEntries fetches entries that the agent is entitled to, divided in lists, one for regular entries and
// another one for storable entries
func (m *manager) fetchEntries(ctx context.Context) (_ *cache.UpdateEntries, _ *cache.UpdateEntries, _ *taintedAuthorities, err error) {
	// Put all the CSRs in an array to make just one call with all the CSRs.
	counter := telemetry_agent.StartManagerFetchEntriesUpdatesCall(m.c.Metrics)
	defer counter.Done(&err)

	stats, err := m.client.SyncUpdates(ctx, m.syncedEntries, m.syncedBundles)
	if err != nil {
		return nil, nil, nil, err
	}
	telemetry_agent.SetSyncStats(m.c.Metrics, stats)
	update := &client.Update{
		Entries: m.syncedEntries,
		Bundles: m.syncedBundles,
	}

	bundles, err := parseBundles(update.Bundles)
	if err != nil {
		return nil, nil, nil, err
	}

	// Get all Subject Key IDs and KeyIDs of tainted authorities
	var taintedX509Authorities []string
	taintedJWTAuthorities := make(map[string]struct{})
	if b, ok := update.Bundles[m.c.TrustDomain.IDString()]; ok {
		for _, rootCA := range b.RootCas {
			if rootCA.TaintedKey {
				cert, err := x509.ParseCertificate(rootCA.DerBytes)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("failed to parse tainted x509 authority: %w", err)
				}
				subjectKeyID := x509util.SubjectKeyIDToString(cert.SubjectKeyId)
				taintedX509Authorities = append(taintedX509Authorities, subjectKeyID)
			}
		}
		for _, jwtKey := range b.JwtSigningKeys {
			if jwtKey.TaintedKey {
				taintedJWTAuthorities[jwtKey.Kid] = struct{}{}
			}
		}
	}

	cacheEntries := make(map[string]*common.RegistrationEntry)
	storeEntries := make(map[string]*common.RegistrationEntry)

	for entryID, entry := range update.Entries {
		switch {
		case entry.StoreSvid:
			storeEntries[entryID] = entry
		default:
			cacheEntries[entryID] = entry
		}
	}

	return &cache.UpdateEntries{
			Bundles:             bundles,
			RegistrationEntries: cacheEntries,
		}, &cache.UpdateEntries{
			Bundles:             bundles,
			RegistrationEntries: storeEntries,
		}, &taintedAuthorities{
			X509: taintedX509Authorities,
			JWT:  taintedJWTAuthorities,
		}, nil
}

func newCSR(spiffeID spiffeid.ID, keyType workloadkey.KeyType) (crypto.Signer, []byte, error) {
	pk, err := keyType.GenerateSigner()
	if err != nil {
		return nil, nil, err
	}

	csr, err := util.MakeCSR(pk, spiffeID)
	if err != nil {
		return nil, nil, err
	}
	return pk, csr, nil
}

func parseBundles(bundles map[string]*common.Bundle) (map[spiffeid.TrustDomain]*cache.Bundle, error) {
	out := make(map[spiffeid.TrustDomain]*cache.Bundle, len(bundles))
	for _, bundle := range bundles {
		bundle, err := bundleutil.SPIFFEBundleFromProto(bundle)
		if err != nil {
			return nil, err
		}
		td, err := spiffeid.TrustDomainFromString(bundle.TrustDomain().IDString())
		if err != nil {
			return nil, err
		}
		out[td] = bundle
	}
	return out, nil
}

func getNewItemsFromSlice(current map[string]struct{}, items []string) []string {
	var newItems []string
	for _, subjectKeyID := range items {
		if _, ok := current[subjectKeyID]; !ok {
			newItems = append(newItems, subjectKeyID)
		}
	}

	return newItems
}

func getNewItemsFromMap(current map[string]struct{}, items map[string]struct{}) []string {
	var newItems []string
	for subjectKeyID := range items {
		if _, ok := current[subjectKeyID]; !ok {
			newItems = append(newItems, subjectKeyID)
		}
	}

	return newItems
}
