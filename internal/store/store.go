// Package store persists scans and monitoring history in SQLite.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"netpulse/internal/model"
)

// ErrNotFound is returned when a scan does not exist.
var ErrNotFound = errors.New("not found")

// keep bounds the history so the database cannot grow without limit.
const keep = 200

const schema = `
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
  verdict TEXT NOT NULL, json TEXT NOT NULL, baseline INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS rooms(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outages(id INTEGER PRIMARY KEY, start INTEGER NOT NULL,
  end INTEGER NOT NULL DEFAULT 0, hop TEXT NOT NULL, target TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_speeds(ip TEXT PRIMARY KEY, ts INTEGER NOT NULL, json TEXT NOT NULL);`

// Store wraps the database.
type Store struct{ db *sql.DB }

// Open creates or opens the database at path.
func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Reports hold addresses and SSIDs: keep the file private to this user.
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	p := filepath.ToSlash(abs)
	if p[0] != '/' {
		p = "/" + p // Windows drive letter
	}
	dsn := (&url.URL{Scheme: "file", Path: p, RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-2000)"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection means one page cache, so the 2 MB cap is a total.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// SaveScan inserts sc and assigns its ID.
func (s *Store) SaveScan(sc *model.Scan) error {
	b, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	r, err := s.db.Exec("INSERT INTO scans(ts,verdict,json) VALUES(?,?,?)", sc.Time.Unix(), sc.Verdict, string(b))
	if err != nil {
		return err
	}
	sc.ID, err = r.LastInsertId()
	if err == nil {
		_, err = s.db.Exec("DELETE FROM scans WHERE id<=? AND baseline=0", sc.ID-keep)
	}
	return err
}

func (s *Store) scan(where string, args ...any) (*model.Scan, error) {
	var id int64
	var js string
	err := s.db.QueryRow("SELECT id,json FROM scans "+where, args...).Scan(&id, &js)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sc := &model.Scan{}
	if err := json.Unmarshal([]byte(js), sc); err != nil {
		return nil, err
	}
	sc.ID = id
	return sc, nil
}

// Get returns one scan.
func (s *Store) Get(id int64) (*model.Scan, error) { return s.scan("WHERE id=?", id) }

// Latest returns the newest scan.
func (s *Store) Latest() (*model.Scan, error) { return s.scan("ORDER BY id DESC LIMIT 1") }

// Baseline returns the scan to compare id against: the pinned "before" scan,
// otherwise the one preceding id. A missing baseline is (nil, ErrNotFound).
func (s *Store) Baseline(id int64) (*model.Scan, error) {
	sc, err := s.scan("WHERE baseline=1 AND id<? LIMIT 1", id)
	if errors.Is(err, ErrNotFound) {
		var pinned bool
		s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM scans WHERE baseline=1 AND id=?)", id).Scan(&pinned)
		if pinned {
			return nil, ErrNotFound
		}
		return s.scan("WHERE id<? ORDER BY id DESC LIMIT 1", id)
	}
	return sc, err
}

// SetBaseline pins id as the "before fix" scan.
func (s *Store) SetBaseline(id int64) error {
	var ok bool
	if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM scans WHERE id=?)", id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	_, err := s.db.Exec("UPDATE scans SET baseline=(id=?)", id)
	return err
}

// Summary is a history row.
type Summary struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Verdict  string    `json:"verdict"`
	Baseline bool      `json:"baseline"`
}

// List returns up to n scans, newest first.
func (s *Store) List(n int) ([]Summary, error) {
	out := []Summary{}
	err := s.each("SELECT id,ts,verdict,baseline FROM scans ORDER BY id DESC LIMIT ?", []any{n}, func(r *sql.Rows) error {
		var x Summary
		var ts int64
		err := r.Scan(&x.ID, &ts, &x.Verdict, &x.Baseline)
		x.Time = time.Unix(ts, 0)
		out = append(out, x)
		return err
	})
	return out, err
}

func (s *Store) each(q string, args []any, fn func(*sql.Rows) error) error {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// jsonRows decodes a single JSON column into a slice.
func jsonRows[T any](s *Store, q string) ([]T, error) {
	out := []T{}
	err := s.each(q, nil, func(r *sql.Rows) error {
		var js string
		var v T
		if err := r.Scan(&js); err != nil {
			return err
		}
		err := json.Unmarshal([]byte(js), &v)
		out = append(out, v)
		return err
	})
	return out, err
}

// AddRoom stores a walk-through measurement.
func (s *Store) AddRoom(r model.RoomTest) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	res, err := s.db.Exec("INSERT INTO rooms(ts,json) VALUES(?,?)", r.Time.Unix(), string(b))
	if err == nil {
		id, _ := res.LastInsertId()
		_, err = s.db.Exec("DELETE FROM rooms WHERE id<=?", id-keep)
	}
	return err
}

// Rooms returns the newest 100 room tests.
func (s *Store) Rooms() ([]model.RoomTest, error) {
	return jsonRows[model.RoomTest](s, "SELECT json FROM rooms ORDER BY id DESC LIMIT 100")
}

// ClearRooms deletes the walk-through history.
func (s *Store) ClearRooms() error {
	_, err := s.db.Exec("DELETE FROM rooms")
	return err
}

// StartOutage records the beginning of an outage.
func (s *Store) StartOutage(o model.Outage) (int64, error) {
	r, err := s.db.Exec("INSERT INTO outages(start,hop,target) VALUES(?,?,?)", o.Start.Unix(), o.Hop, o.Target)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// EndOutage closes an outage.
func (s *Store) EndOutage(id int64, end time.Time) error {
	_, err := s.db.Exec("UPDATE outages SET end=? WHERE id=?", end.Unix(), id)
	return err
}

// Outages returns outages that started after since, newest first.
func (s *Store) Outages(since time.Time) ([]model.Outage, error) {
	out := []model.Outage{}
	err := s.each("SELECT start,end,hop,target FROM outages WHERE start>=? ORDER BY start DESC LIMIT 500", []any{since.Unix()}, func(r *sql.Rows) error {
		var o model.Outage
		var a, b int64
		err := r.Scan(&a, &b, &o.Hop, &o.Target)
		o.Start = time.Unix(a, 0)
		if b != 0 {
			o.End = time.Unix(b, 0)
		}
		out = append(out, o)
		return err
	})
	return out, err
}

// AddDeviceSpeed keeps the latest result per device.
func (s *Store) AddDeviceSpeed(d model.DeviceSpeed) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT INTO device_speeds(ip,ts,json) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET ts=excluded.ts, json=excluded.json", d.IP, d.Time.Unix(), string(b))
	if err == nil {
		_, err = s.db.Exec("DELETE FROM device_speeds WHERE ip NOT IN (SELECT ip FROM device_speeds ORDER BY ts DESC LIMIT ?)", keep)
	}
	return err
}

// DeviceSpeeds returns the latest result of each device.
func (s *Store) DeviceSpeeds() ([]model.DeviceSpeed, error) {
	return jsonRows[model.DeviceSpeed](s, "SELECT json FROM device_speeds ORDER BY ts DESC LIMIT 100")
}
