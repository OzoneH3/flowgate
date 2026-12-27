// Package store persists only remembered rules. Pending packets and Once grants
// are intentionally never serialized.
package store

import (
	"database/sql"
	"encoding/json"
	"flowgate/internal/policy"
	"fmt"
	_ "github.com/mattn/go-sqlite3"
	"io"
	"net/url"
	"os"
	"strings"
	"syscall"
)

type Store struct {
	db    *sql.DB
	owner *os.File
}

func Open(path string) (*Store, error) {
	return open(path, false, true)
}

// OpenExclusive locks the database inode for the lifetime of the daemon.
func OpenExclusive(path string) (*Store, error) {
	return open(path, true, true)
}

// OpenExistingExclusive allows normal SQLite rollback under the writer lock,
// but never initializes an absent or incomplete policy during protected restore.
func OpenExistingExclusive(path string) (*Store, error) {
	return open(path, true, false)
}

func open(path string, exclusive, create bool) (*Store, error) {
	st, err := os.Lstat(path)
	fresh := os.IsNotExist(err) && create
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if fresh {
		// Sidecars may be the only remaining recovery information.
		for _, suffix := range []string{"-journal", "-wal", "-shm"} {
			if _, e := os.Lstat(path + suffix); !os.IsNotExist(e) {
				return nil, fmt.Errorf("cannot establish fresh rule database: check %s", path+suffix)
			}
		}
		flags |= os.O_CREATE | os.O_EXCL
	} else if err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("rule database must be a private regular file")
	} else if !exclusive {
		return openSQLite(path, false)
	}

	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	if !exclusive {
		f.Close()
		return openSQLite(path, true)
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another daemon owns this rule database: %w", err)
	}
	if current, err := os.Lstat(path); err != nil || !sameDatabase(f, current) {
		f.Close()
		return nil, fmt.Errorf("rule database changed while acquiring ownership")
	}
	s, err := openSQLite(path, fresh)
	if err != nil {
		f.Close()
	} else {
		s.owner = f
	}
	return s, err
}

func sameDatabase(f *os.File, current os.FileInfo) bool {
	locked, err := f.Stat()
	return err == nil && locked.Mode().IsRegular() && locked.Mode().Perm()&0077 == 0 && os.SameFile(locked, current)
}

func openSQLite(path string, fresh bool) (*Store, error) {
	db, err := sql.Open("sqlite3", "file:"+url.PathEscape(path)+"?mode=rw&_busy_timeout=2000&_synchronous=FULL")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	fail := func(e error) (*Store, error) { db.Close(); return nil, e }
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fail(err)
	}
	if version != 1 && !(fresh && version == 0) {
		return fail(fmt.Errorf("unsupported rule database version %d", version))
	}
	if version == 0 {
		var n int
		if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&n); err != nil {
			return fail(err)
		}
		if n != 0 {
			return fail(fmt.Errorf("unversioned nonempty database"))
		}
		if _, err = db.Exec("BEGIN; CREATE TABLE rules(id TEXT PRIMARY KEY, document TEXT NOT NULL CHECK(length(document)<=16384)); PRAGMA user_version=1; COMMIT;"); err != nil {
			return fail(err)
		}
	}
	if err = checkIntegrity(db); err != nil {
		return fail(err)
	}
	s := &Store{db: db}
	if _, err = s.Load(); err != nil {
		return fail(err)
	}
	return s, nil
}

func (s *Store) Close() error {
	err := s.db.Close()
	if s.owner != nil {
		s.owner.Close()
	}
	return err
}
func (s *Store) Load() ([]policy.Rule, error) {
	rows, err := s.db.Query("SELECT id, document FROM rules ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Rule{}
	total := 0
	for rows.Next() {
		var id, doc string
		if err = rows.Scan(&id, &doc); err != nil {
			return nil, err
		}
		if len(doc) > policy.MaxRuleBytes {
			return nil, fmt.Errorf("oversized stored rule")
		}
		total += len(doc)
		if total > policy.MaxInventoryBytes {
			return nil, policy.ErrInventorySize
		}
		var r policy.Rule
		decoder := json.NewDecoder(strings.NewReader(doc))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&r); err != nil {
			return nil, err
		}
		if decoder.Decode(new(any)) != io.EOF {
			return nil, fmt.Errorf("trailing stored data")
		}
		// Earlier device-dependent file stamps match again after a reboot.
		policy.MigrateRevisions(&r)
		if err = r.Validate(); err != nil {
			return nil, err
		}
		if id != r.ID || r.Created.IsZero() {
			return nil, fmt.Errorf("invalid stored rule identity/creation time")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Replace commits the complete rule set atomically, before a verdict may
// depend on it. A failed transaction leaves both policy and disk unchanged.
func (s *Store) Replace(rules []policy.Rule) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM rules"); err != nil {
		return err
	}
	insert, err := tx.Prepare("INSERT INTO rules VALUES(?,?)")
	if err != nil {
		return err
	}
	defer insert.Close()
	total := 0
	for _, r := range rules {
		if err = r.Validate(); err != nil {
			return err
		}
		b, err := policy.RuleDocument(r)
		if err != nil {
			return err
		}
		total += len(b)
		if total > policy.MaxInventoryBytes {
			return policy.ErrInventorySize
		}
		if r.Created.IsZero() {
			return fmt.Errorf("invalid stored rule")
		}
		if _, err = insert.Exec(r.ID, string(b)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func checkIntegrity(db *sql.DB) error {
	var check string
	if err := db.QueryRow("PRAGMA quick_check").Scan(&check); err != nil || check != "ok" {
		return fmt.Errorf("rule database integrity failure: %s: %v", check, err)
	}
	return nil
}

// ReadRules does not create state or acquire a writer; the boot guard uses only
// validated preset protocol scopes from an existing root-owned database.
func ReadRules(path string) ([]policy.Rule, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("rule database must be a private owned regular file")
	}
	db, err := sql.Open("sqlite3", "file:"+url.PathEscape(path)+"?mode=ro&_busy_timeout=2000")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, fmt.Errorf("unsupported rule database version %d", version)
	}
	if err = checkIntegrity(db); err != nil {
		return nil, err
	}
	s := &Store{db: db}
	return s.Load()
}
