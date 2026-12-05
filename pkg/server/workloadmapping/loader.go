package workloadmapping

import (
	"encoding/json"
	"fmt"
	"os"
)

// mappingFile is the on-disk JSON schema for the selector mapping table.
//
//	{
//	  "version": 1,
//	  "bindings": [
//	    {
//	      "id": "payments-api",
//	      "selectors": [
//	        {"type": "k8s", "value": "ns:payments"},
//	        {"type": "k8s", "value": "sa:payments-api"}
//	      ],
//	      "namespace": "payments",
//	      "service_account": "payments-api",
//	      "trust_domain": "example.org"
//	    }
//	  ]
//	}
type mappingFile struct {
	Version int   `json:"version"`
	Rows    []Row `json:"bindings"`
}

// LoadRowsJSON parses a mapping table document and validates every row.
func LoadRowsJSON(data []byte) ([]Row, error) {
	var document mappingFile
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("workloadmapping: parsing mapping document: %w", err)
	}
	if len(document.Rows) == 0 {
		return nil, fmt.Errorf("workloadmapping: mapping document contains no bindings")
	}
	for index, row := range document.Rows {
		if err := row.Validate(); err != nil {
			return nil, fmt.Errorf("workloadmapping: invalid binding at index %d: %w", index, err)
		}
	}
	return document.Rows, nil
}

// LoadStoreFile reads and validates a mapping table file into a Store.
func LoadStoreFile(path string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("workloadmapping: reading mapping file %q: %w", path, err)
	}
	rows, err := LoadRowsJSON(data)
	if err != nil {
		return nil, err
	}
	store := NewStore()
	if err := store.ReplaceAll(rows); err != nil {
		return nil, err
	}
	return store, nil
}

// LoadGuardFile reads a mapping table file and returns an issuance Guard.
func LoadGuardFile(path string) (*Guard, error) {
	store, err := LoadStoreFile(path)
	if err != nil {
		return nil, err
	}
	return NewGuard(store), nil
}

// WriteRowsJSON is a small helper used by tests and tooling to serialize a
// table document.
func WriteRowsJSON(rows []Row) ([]byte, error) {
	return json.MarshalIndent(mappingFile{Version: 1, Rows: rows}, "", "  ")
}
