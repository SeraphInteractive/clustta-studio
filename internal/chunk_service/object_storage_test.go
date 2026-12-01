package chunk_service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jmoiron/sqlx"
	_ "github.com/mattn/go-sqlite3"
)

func openChunkTestDB(t *testing.T, id string) *sqlx.DB {
	t.Helper()
	db, err := sqlx.Open("sqlite3", t.TempDir()+"/project.clst")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.MustExec(`
		CREATE TABLE config (name TEXT PRIMARY KEY, value TEXT, mtime INTEGER DEFAULT 0, synced BOOLEAN DEFAULT 0);
		CREATE TABLE project_storage (id INTEGER PRIMARY KEY, mode TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0);
		CREATE TABLE chunk (hash TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL, size INTEGER NOT NULL);
		CREATE TABLE chunk_ref (hash TEXT PRIMARY KEY NOT NULL, storage_key TEXT NOT NULL, size INTEGER NOT NULL, created_at INTEGER NOT NULL);
		INSERT INTO config (name, value) VALUES ('project_id', ?);
	`, id)
	return db
}

func TestObjectStorageRoundTripAndDelete(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	lastAuth := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") || r.Header.Get("x-amz-content-sha256") == "" || r.Header.Get("x-amz-date") == "" {
			http.Error(w, "missing sigv4 headers", http.StatusForbidden)
			return
		}
		mu.Lock()
		lastAuth = auth
		mu.Unlock()

		prefix := "/stairway-chunks"
		path := strings.TrimPrefix(r.URL.Path, prefix)
		key := strings.TrimLeft(path, "/")

		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				p := r.URL.Query().Get("prefix")
				type contentItem struct {
					Key string `xml:"Key"`
				}
				var items []contentItem
				mu.Lock()
				for k := range objects {
					if strings.HasPrefix(k, p) {
						items = append(items, contentItem{Key: k})
					}
				}
				mu.Unlock()
				_ = xml.NewEncoder(w).Encode(struct {
					XMLName  xml.Name      `xml:"ListBucketResult"`
					Contents []contentItem `xml:"Contents"`
				}{Contents: items})
				return
			}
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(data)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	t.Cleanup(func() { _ = ConfigureObjectStorage(ObjectStorageConfig{}) })
	if err := ConfigureObjectStorage(ObjectStorageConfig{
		Endpoint:        srv.URL,
		Region:          "auto",
		Bucket:          "stairway-chunks",
		AccessKeyID:     "test-access",
		SecretAccessKey: "test-secret",
		ForcePathStyle:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateStorageMode(StorageModeObjectStorage); err != nil {
		t.Fatalf("expected object_storage valid: %v", err)
	}

	db := openChunkTestDB(t, "proj-stairway")
	tx := db.MustBegin()
	if err := SetProjectStorageMode(tx, StorageModeObjectStorage); err != nil {
		t.Fatal(err)
	}

	payload := []byte("compressed-blend-delta-bytes")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	if err := StoreChunk(tx, hash, payload, len(payload)); err != nil {
		t.Fatalf("StoreChunk failed: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	expectedKey := "proj-stairway/chunks/" + hash[:2] + "/" + hash[2:4] + "/" + hash
	mu.Lock()
	stored, ok := objects[expectedKey]
	authSeen := lastAuth
	mu.Unlock()
	if !ok || string(stored) != string(payload) {
		t.Fatalf("expected object at %s, got ok=%v len=%d", expectedKey, ok, len(stored))
	}
	if !strings.Contains(authSeen, "Credential=test-access/") || !strings.Contains(authSeen, "/auto/s3/aws4_request") {
		t.Fatalf("unexpected sigv4 credential scope: %s", authSeen)
	}

	readTx := db.MustBegin()
	defer readTx.Rollback()
	if !ChunkExists(hash, readTx, map[string]bool{}) {
		t.Fatal("expected ChunkExists true")
	}
	info, err := GetChunkInfo(readTx, hash)
	if err != nil || info.Size != len(payload) {
		t.Fatalf("GetChunkInfo failed: info=%+v err=%v", info, err)
	}
	got, err := ReadChunk(readTx, hash)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("ReadChunk failed: got=%q err=%v", string(got), err)
	}

	if err := DeleteProjectStorage(readTx); err != nil {
		t.Fatalf("DeleteProjectStorage failed: %v", err)
	}
	mu.Lock()
	remaining := len(objects)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected all project objects deleted, remaining=%d", remaining)
	}
}
