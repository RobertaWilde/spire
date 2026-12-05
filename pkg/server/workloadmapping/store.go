package workloadmapping

import (
	"sync"
	"sync/atomic"
)

// Store is a concurrency-safe holder for the mapping Table.
//
// Reads take a lock-free atomic snapshot pointer; writers serialize on
// updateMu, build a fresh immutable Table and atomically swap it in. A failed
// update (invalid rows) leaves the previous snapshot untouched, so concurrent
// matchers always observe a complete, internally consistent table.
type Store struct {
	current  atomic.Pointer[Table]
	updateMu sync.Mutex
	version  atomic.Uint64
}

// NewStore returns an empty store. An empty table resolves nothing, so a Guard
// backed by it denies every issuance until rows are loaded.
func NewStore() *Store {
	store := &Store{}
	store.current.Store(&Table{})
	return store
}

// NewStoreFromRows validates rows and returns a store containing them.
func NewStoreFromRows(rows []Row) (*Store, error) {
	table, err := NewTable(rows)
	if err != nil {
		return nil, err
	}
	store := NewStore()
	store.current.Store(table)
	store.version.Store(1)
	return store, nil
}

// Snapshot returns the current immutable table.
func (s *Store) Snapshot() *Table {
	if s == nil {
		return &Table{}
	}
	if table := s.current.Load(); table != nil {
		return table
	}
	return &Table{}
}

// Version returns the monotonically increasing table version. It increments on
// every successful ReplaceAll/UpsertRow/DeleteRow.
func (s *Store) Version() uint64 {
	if s == nil {
		return 0
	}
	return s.version.Load()
}

// ReplaceAll validates the new rows and atomically replaces the whole table.
// On validation failure the current table is retained and the error returned.
func (s *Store) ReplaceAll(rows []Row) error {
	table, err := NewTable(rows)
	if err != nil {
		return err
	}
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.current.Store(table)
	s.version.Add(1)
	return nil
}

// UpsertRow inserts or replaces the row with the same ID. Rows without an ID
// are appended. The update is copy-on-write: the existing snapshot is read,
// modified and published as a new table.
func (s *Store) UpsertRow(row Row) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	rows := s.Snapshot().Rows()
	if row.ID != "" {
		replaced := false
		for i, existing := range rows {
			if existing.ID == row.ID {
				rows[i] = row
				replaced = true
				break
			}
		}
		if !replaced {
			rows = append(rows, row)
		}
	} else {
		rows = append(rows, row)
	}
	table, err := NewTable(rows)
	if err != nil {
		return err
	}
	s.current.Store(table)
	s.version.Add(1)
	return nil
}

// DeleteRow removes the row with the given ID. It returns false if no row with
// that ID existed.
func (s *Store) DeleteRow(id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	rows := s.Snapshot().Rows()
	filtered := make([]Row, 0, len(rows))
	found := false
	for _, row := range rows {
		if row.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, row)
	}
	if !found {
		return false, nil
	}
	table, err := NewTable(filtered)
	if err != nil {
		return false, err
	}
	s.current.Store(table)
	s.version.Add(1)
	return true, nil
}
