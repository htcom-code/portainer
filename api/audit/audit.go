// Package audit records who signed in to Portainer and what they did. The records are kept in a
// database of their own: in the main one they would be part of every backup twice,
// once in the database file and once in its JSON export.
package audit

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/database/boltdb"
	"github.com/portainer/portainer/api/filesystem"

	"github.com/rs/zerolog/log"
	bolt "go.etcd.io/bbolt"
)

const (
	// DefaultRetentionDays is how long records are kept when the settings do not say it.
	DefaultRetentionDays = 90
	// MaxRetentionDays is the longest time that can be set.
	MaxRetentionDays = 3650

	directory      = "audit"
	authLogsBucket = "auth_logs"

	// maxFieldLength limits what a client can make the server store.
	maxFieldLength = 256
)

var buckets = []string{authLogsBucket, activityLogsBucket}

// ErrUnavailable is returned when the audit database could not be opened.
var ErrUnavailable = errors.New("the audit database is not available")

// AuthEvent is what happened. The values are the ones the UI uses.
type AuthEvent int

const (
	_ AuthEvent = iota
	AuthSuccess
	AuthFailure
	Logout
)

// AuthLog is one sign-in, failed sign-in or sign-out.
type AuthLog struct {
	ID        int   `json:"id" example:"1"`
	Timestamp int64 `json:"timestamp" example:"1766824800"`
	// Type is 1 for a sign-in, 2 for a failed sign-in and 3 for a sign-out
	Type AuthEvent `json:"type" example:"1" enums:"1,2,3"`
	// Context is how the user signed in: 1 for a password, 2 for LDAP, 3 for OAuth, 0 when it is not known
	Context portainer.AuthenticationMethod `json:"context" example:"1" enums:"0,1,2,3"`
	// UserID is 0 when the sign-in did not lead to a user
	UserID portainer.UserID `json:"userId" example:"1"`
	// Username is empty for a failed sign-in with a name that no user has, because people type passwords in that field
	Username string `json:"username" example:"admin"`
	// Origin is the address of the client
	Origin string `json:"origin" example:"192.0.2.10"`
}

// AuthLogQuery selects authentication logs. The zero value selects all, oldest first.
type AuthLogQuery struct {
	// After and Before are Unix times in seconds, 0 for no limit
	After, Before int64
	// Keyword is searched in the username and the origin
	Keyword  string
	Types    []AuthEvent
	Contexts []portainer.AuthenticationMethod
	SortBy   string
	SortDesc bool
	Offset   int
	// Limit is the size of a page, 0 for no limit
	Limit int
}

// Service stores audit records. A nil Service is valid and records nothing, so that
// a damaged audit database does not keep Portainer from starting.
type Service struct {
	connection *boltdb.DbConnection
	now        func() time.Time
}

// Open opens the audit database below dataPath. It is encrypted when a key is given,
// like the main database.
func Open(dataPath string, encryptionKey []byte) (*Service, error) {
	path := filesystem.JoinPaths(dataPath, directory)
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create the audit directory: %w", err)
	}

	connection := &boltdb.DbConnection{Path: path, EncryptionKey: encryptionKey}
	if err := connection.SetEncrypted(encryptionKey != nil); err != nil {
		return nil, err
	}

	if err := connection.Open(); err != nil {
		return nil, fmt.Errorf("failed to open the audit database: %w", err)
	}

	for _, bucket := range buckets {
		if err := connection.SetServiceName(bucket); err != nil {
			return nil, errors.Join(err, connection.Close())
		}
	}

	return &Service{connection: connection, now: time.Now}, nil
}

// Close closes the audit database.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}

	return s.connection.Close()
}

// RecordAuth stores an authentication event. The ID and the time are set here. A
// failure is logged and not returned: nobody is locked out because of a full disk.
func (s *Service) RecordAuth(entry AuthLog) {
	if s == nil {
		return
	}

	entry.Timestamp = s.now().Unix()
	entry.Username = truncate(entry.Username, maxFieldLength)
	entry.Origin = truncate(entry.Origin, maxFieldLength)

	if err := s.connection.CreateObject(authLogsBucket, func(id uint64) (int, any) {
		entry.ID = int(id)
		return entry.ID, &entry
	}); err != nil {
		log.Error().Err(err).Msg("failed to record an authentication event")
	}
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}

	return strings.ToValidUTF8(value[:limit], "")
}

// AuthLogs returns the page of logs that query selects, and how many match in total.
func (s *Service) AuthLogs(query AuthLogQuery) ([]AuthLog, int, error) {
	return find(s, authLogsBucket, query.matches, query.compare, query.Offset, query.Limit)
}

func find[T any](s *Service, bucket string, matches func(*T) bool, compare func(a, b T) int, offset, limit int) ([]T, int, error) {
	if s == nil {
		return nil, 0, ErrUnavailable
	}

	logs := []T{}

	if err := s.connection.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucket)).ForEach(func(_, value []byte) error {
			var entry T
			if err := s.connection.UnmarshalObject(value, &entry); err != nil {
				return err
			}

			if matches(&entry) {
				logs = append(logs, entry)
			}

			return nil
		})
	}); err != nil {
		return nil, 0, err
	}

	slices.SortFunc(logs, compare)

	total := len(logs)
	start := min(max(offset, 0), total)
	end := total
	if limit > 0 {
		end = min(start+min(limit, total), total)
	}

	return logs[start:end], total, nil
}

func (q *AuthLogQuery) matches(entry *AuthLog) bool {
	if q.After != 0 && entry.Timestamp < q.After || q.Before != 0 && entry.Timestamp > q.Before {
		return false
	}

	if len(q.Types) > 0 && !slices.Contains(q.Types, entry.Type) {
		return false
	}

	if len(q.Contexts) > 0 && !slices.Contains(q.Contexts, entry.Context) {
		return false
	}

	keyword := strings.ToLower(q.Keyword)

	return strings.Contains(strings.ToLower(entry.Username), keyword) || strings.Contains(strings.ToLower(entry.Origin), keyword)
}

func (q *AuthLogQuery) compare(a, b AuthLog) int {
	order := 0

	switch strings.ToLower(q.SortBy) {
	case "username":
		order = strings.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username))
	case "origin":
		order = strings.Compare(a.Origin, b.Origin)
	case "context":
		order = cmp.Compare(a.Context, b.Context)
	case "type":
		order = cmp.Compare(a.Type, b.Type)
	}

	// IDs are given out in the order of the events
	order = cmp.Or(order, cmp.Compare(a.ID, b.ID))
	if q.SortDesc {
		return -order
	}

	return order
}

// DeleteOlderThan removes the records that are older than retention.
func (s *Service) DeleteOlderThan(retention time.Duration) error {
	if s == nil {
		return nil
	}

	limit := s.now().Add(-retention).Unix()

	return s.connection.Update(func(tx *bolt.Tx) error {
		for _, bucket := range buckets {
			if err := s.deleteBefore(tx.Bucket([]byte(bucket)), limit); err != nil {
				return err
			}
		}

		return nil
	})
}

func (s *Service) deleteBefore(bucket *bolt.Bucket, limit int64) error {
	// Collected first: deleting while a cursor moves can skip records.
	var expired [][]byte

	cursor := bucket.Cursor()
	for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
		var entry struct {
			Timestamp int64 `json:"timestamp"`
		}
		if err := s.connection.UnmarshalObject(value, &entry); err != nil {
			return err
		}

		// Records are in the order of time
		if entry.Timestamp >= limit {
			break
		}

		expired = append(expired, slices.Clone(key))
	}

	for _, key := range expired {
		if err := bucket.Delete(key); err != nil {
			return err
		}
	}

	return nil
}
