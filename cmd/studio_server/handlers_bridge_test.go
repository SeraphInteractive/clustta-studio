package main

import (
	"bytes"
	"clustta/internal/chunk_service"
	"clustta/internal/constants"
	"clustta/internal/repository"
	"clustta/internal/repository/models"
	"clustta/internal/repository/repositorypb"
	"clustta/internal/repository/sync_service"
	"clustta/internal/settings"
	"clustta/internal/studio_users_service"
	"clustta/internal/utils"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/zstd"
	"github.com/alexedwards/scs/v2"
	kzstd "github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/proto"
)

func newMockS3Server(t *testing.T) (*httptest.Server, map[string][]byte) {
	t.Helper()
	var mu sync.Mutex
	objects := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/stairway-test/")
		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read error", http.StatusBadRequest)
				return
			}
			objects[key] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				w.Header().Set("Content-Type", "application/xml")
				w.Write([]byte(`<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`))
				return
			}
			data, ok := objects[key]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write(data)
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, objects
}

func setupBridgeTestServer(t *testing.T) (http.Handler, *httptest.Server, map[string][]byte) {
	t.Helper()
	_ = settings.InitializeServer()
	tmp := t.TempDir()

	prevConfig := CONFIG
	prevSession := sessionManager
	prevUsersPath := constants.StudioUsersDBPath
	t.Cleanup(func() {
		CONFIG = prevConfig
		sessionManager = prevSession
		constants.StudioUsersDBPath = prevUsersPath
		_ = chunk_service.ConfigureObjectStorage(chunk_service.ObjectStorageConfig{})
	})

	s3Srv, objects := newMockS3Server(t)
	if err := chunk_service.ConfigureObjectStorage(chunk_service.ObjectStorageConfig{
		Endpoint:        s3Srv.URL,
		Region:          "auto",
		Bucket:          "stairway-test",
		AccessKeyID:     "test-ak",
		SecretAccessKey: "test-sk",
		ForcePathStyle:  true,
	}); err != nil {
		t.Fatalf("configure mock s3: %v", err)
	}

	usersDB := filepath.Join(tmp, "studio_users.db")
	projectsDir := filepath.Join(tmp, "projects")
	storageDir := filepath.Join(tmp, "storage")
	CONFIG = Config{
		DataDir:              tmp,
		ProjectsDir:          projectsDir,
		SharedProjectsDir:    filepath.Join(tmp, "shared"),
		StorageDir:           storageDir,
		ServerURL:            "http://127.0.0.1:8080",
		StudioUsersDB:        usersDB,
		Private:              true,
		AllowPublicRegister:  false,
		DisableDefaultAdmin:  true,
		StairwayBridgeSecret: "bridge-secret-123",
	}
	constants.StudioUsersDBPath = usersDB

	if err := studio_users_service.InitDB(usersDB); err != nil {
		t.Fatalf("init users db: %v", err)
	}
	sessionManager = scs.New()

	return NewAPIServer(":0").Handler(), s3Srv, objects
}

func doJSONReq(t *testing.T, handler http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode json: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestStairwayBridgeEndToEnd(t *testing.T) {
	handler, _, s3Objects := setupBridgeTestServer(t)
	bridgeHeaders := map[string]string{"X-Stairway-Bridge-Secret": "bridge-secret-123"}
	project := "Project Stairway"
	escapedProject := url.PathEscape(project)

	// public registration and unauthenticated bridge calls must be blocked
	regRec := doJSONReq(t, handler, http.MethodPost, "/auth/register", map[string]string{
		"email":    "rogue@example.com",
		"password": "secret",
	}, nil)
	if regRec.Code != http.StatusUnauthorized && regRec.Code != http.StatusForbidden {
		t.Fatalf("expected registration blocked, got %d (%s)", regRec.Code, regRec.Body.String())
	}

	noSecretRec := doJSONReq(t, handler, http.MethodPost, "/bridge/users/sync", map[string]string{"user_id": "u1"}, nil)
	if noSecretRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected missing bridge secret 401, got %d", noSecretRec.Code)
	}

	// seed admin + bootstrap project before adding artists
	adminSync := doJSONReq(t, handler, http.MethodPost, "/bridge/users/sync", map[string]any{
		"user_id":           "admin-1",
		"username":          "director",
		"first_name":        "Alex",
		"last_name":         "Director",
		"email":             "director@stairway.local",
		"active":            true,
		"studio_role":       "admin",
		"all_departments":   true,
		"browse_department": true,
		"soft_lock_exempt":  true,
	}, bridgeHeaders)
	if adminSync.Code != http.StatusOK {
		t.Fatalf("admin sync failed: %d %s", adminSync.Code, adminSync.Body.String())
	}

	bootRec := doJSONReq(t, handler, http.MethodPost, "/bridge/projects/"+escapedProject+"/bootstrap", map[string]string{
		"admin_user_id": "admin-1",
	}, bridgeHeaders)
	if bootRec.Code != http.StatusOK {
		t.Fatalf("bootstrap failed: %d %s", bootRec.Code, bootRec.Body.String())
	}

	// verify ignore list, common shared folder, and object_storage mode were seeded
	projectPath := filepath.Join(CONFIG.ProjectsDir, project+".clst")
	pDB, err := utils.OpenDb(projectPath)
	if err != nil {
		t.Fatalf("open bootstrapped project: %v", err)
	}
	ptxBoot, err := pDB.Beginx()
	if err != nil {
		t.Fatalf("begin boot inspect tx: %v", err)
	}
	mode, err := chunk_service.GetProjectStorageMode(ptxBoot)
	ptxBoot.Rollback()
	if err != nil || mode != chunk_service.StorageModeObjectStorage {
		t.Fatalf("expected storage mode object_storage, got %q (err=%v)", mode, err)
	}
	var ignoreVal string
	if err := pDB.Get(&ignoreVal, "SELECT value FROM config WHERE name = 'ignore_list'"); err != nil || !strings.Contains(ignoreVal, ".blend1") {
		t.Fatalf("expected blender ignore_list in config, got %q (err=%v)", ignoreVal, err)
	}
	pDB.Close()

	// sync users into the bootstrapped project with scoped policies
	users := []map[string]any{
		{
			"user_id":           "admin-1",
			"username":          "director",
			"first_name":        "Alex",
			"last_name":         "Director",
			"email":             "director@stairway.local",
			"active":            true,
			"studio_role":       "admin",
			"project_name":      project,
			"all_departments":   true,
			"browse_department": true,
			"soft_lock_exempt":  true,
		},
		{
			"user_id":           "anim-1",
			"username":          "anim_alice",
			"first_name":        "Alice",
			"last_name":         "Anim",
			"email":             "alice@stairway.local",
			"active":            true,
			"studio_role":       "artist",
			"project_name":      project,
			"departments":       []string{"animation"},
			"browse_department": false,
			"soft_lock_exempt":  false,
			"role_capabilities": map[string]bool{
				"view_collection": true, "view_asset": true, "view_checkpoint": true,
				"create_checkpoint": true, "pull_chunk": true, "change_status": true,
			},
		},
		{
			"user_id":           "anim-2",
			"username":          "anim_bob",
			"first_name":        "Bob",
			"last_name":         "Anim",
			"email":             "bob@stairway.local",
			"active":            true,
			"studio_role":       "artist",
			"project_name":      project,
			"departments":       []string{"animation"},
			"browse_department": false,
			"soft_lock_exempt":  false,
			"role_capabilities": map[string]bool{
				"view_collection": true, "view_asset": true, "view_checkpoint": true,
				"create_checkpoint": true, "pull_chunk": true, "change_status": true,
			},
		},
		{
			"user_id":           "sup-anim",
			"username":          "sup_carol",
			"first_name":        "Carol",
			"last_name":         "Lead",
			"email":             "carol@stairway.local",
			"active":            true,
			"studio_role":       "artist",
			"project_name":      project,
			"departments":       []string{"animation"},
			"browse_department": true,
			"soft_lock_exempt":  true,
			"role_capabilities": map[string]bool{
				"view_collection": true, "create_collection": true, "update_collection": true,
				"view_asset": true, "create_asset": true, "update_asset": true,
				"view_checkpoint": true, "create_checkpoint": true, "pull_chunk": true,
				"assign_asset": true, "unassign_asset": true, "change_status": true,
				"set_done_asset": true, "set_retake_asset": true, "view_done_asset": true,
				"manage_dependencies": true, "manage_tags": true,
			},
		},
		{
			"user_id":           "readonly-1",
			"username":          "viewer_dan",
			"first_name":        "Dan",
			"last_name":         "Viewer",
			"email":             "dan@stairway.local",
			"active":            true,
			"studio_role":       "artist",
			"project_name":      project,
			"departments":       []string{"animation"},
			"browse_department": true,
			"soft_lock_exempt":  false,
			"role_capabilities": map[string]bool{
				"view_collection": true, "view_asset": true, "view_checkpoint": true,
				"create_checkpoint": false, "pull_chunk": false,
			},
		},
	}
	for _, u := range users {
		rec := doJSONReq(t, handler, http.MethodPost, "/bridge/users/sync", u, bridgeHeaders)
		if rec.Code != http.StatusOK {
			t.Fatalf("sync user %v failed: %d %s", u["user_id"], rec.Code, rec.Body.String())
		}
	}

	// issue Connect Keys and verify single-use exchange (with distinct RemoteAddrs to avoid auth rate limit)
	loginWithConnectKey := func(userID, username, remoteIP string) string {
		keyRec := doJSONReq(t, handler, http.MethodPost, "/bridge/users/"+userID+"/connect-key", nil, bridgeHeaders)
		if keyRec.Code != http.StatusOK {
			t.Fatalf("connect-key failed for %s: %d %s", userID, keyRec.Code, keyRec.Body.String())
		}
		var kr struct {
			ConnectKey string `json:"connect_key"`
		}
		_ = json.Unmarshal(keyRec.Body.Bytes(), &kr)
		if !strings.HasPrefix(kr.ConnectKey, "stwy_") {
			t.Fatalf("unexpected connect_key format: %q", kr.ConnectKey)
		}

		// wrong secret must fail
		reqBad := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"email":"`+username+`","password":"wrong"}`))
		reqBad.Header.Set("Content-Type", "application/json")
		reqBad.Header.Set("Clustta-Agent", "Clustta/0.4.42")
		reqBad.RemoteAddr = remoteIP + ":1001"
		recBad := httptest.NewRecorder()
		handler.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for wrong password, got %d", recBad.Code)
		}

		// valid Connect Key exchanges for an API token
		reqOK := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"email":"`+username+`","password":"`+kr.ConnectKey+`"}`))
		reqOK.Header.Set("Content-Type", "application/json")
		reqOK.Header.Set("Clustta-Agent", "Clustta/0.4.42")
		reqOK.RemoteAddr = remoteIP + ":1002"
		recOK := httptest.NewRecorder()
		handler.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("expected 200 on Connect Key login, got %d (%s)", recOK.Code, recOK.Body.String())
		}
		var lr LoginResponse
		_ = json.Unmarshal(recOK.Body.Bytes(), &lr)
		if !lr.Login || lr.SessionId == "" {
			t.Fatalf("expected SessionId API token, got %+v", lr)
		}

		// replaying the same Connect Key must be rejected
		reqReplay := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"email":"`+username+`","password":"`+kr.ConnectKey+`"}`))
		reqReplay.Header.Set("Content-Type", "application/json")
		reqReplay.Header.Set("Clustta-Agent", "Clustta/0.4.42")
		reqReplay.RemoteAddr = remoteIP + ":1003"
		recReplay := httptest.NewRecorder()
		handler.ServeHTTP(recReplay, reqReplay)
		if recReplay.Code != http.StatusUnauthorized {
			t.Fatalf("expected Connect Key replay 401, got %d", recReplay.Code)
		}
		return lr.SessionId
	}

	anim1Token := loginWithConnectKey("anim-1", "anim_alice", "10.0.1.1")
	supToken := loginWithConnectKey("sup-anim", "sup_carol", "10.0.2.1")
	readonlyToken := loginWithConnectKey("readonly-1", "viewer_dan", "10.0.3.1")

	// sync shots across departments
	shots := []map[string]any{
		{
			"shot_id":         "shot-1",
			"shot_code":       "SC01_SH010",
			"scene_number":    1,
			"shot_type":       "animation",
			"department_slug": "animation",
			"assignee_id":     "anim-1",
			"assigner_id":     "sup-anim",
			"status_name":     "wip",
		},
		{
			"shot_id":         "shot-2",
			"shot_code":       "SC01_SH020",
			"scene_number":    1,
			"shot_type":       "animation",
			"department_slug": "animation",
			"assignee_id":     "anim-2",
			"assigner_id":     "sup-anim",
			"status_name":     "wip",
		},
		{
			"shot_id":         "shot-3",
			"shot_code":       "SC01_LT010",
			"scene_number":    1,
			"shot_type":       "lighting",
			"department_slug": "lighting-and-vfx",
			"assignee_id":     "sup-anim",
			"assigner_id":     "admin-1",
			"status_name":     "todo",
		},
	}
	var shot2AssetID, shot1AssetID string
	for _, s := range shots {
		rec := doJSONReq(t, handler, http.MethodPost, "/bridge/projects/"+escapedProject+"/shots/sync", s, bridgeHeaders)
		if rec.Code != http.StatusOK {
			t.Fatalf("shot sync %v failed: %d %s", s["shot_code"], rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if s["shot_id"] == "shot-1" {
			shot1AssetID = out["asset_id"].(string)
		}
		if s["shot_id"] == "shot-2" {
			shot2AssetID = out["asset_id"].(string)
		}
	}

	// contributor anim-1 downloads project data over HTTP: only own SC01_SH010 should appear
	fetchData := func(token string) *repositorypb.ProjectData {
		rec := doJSONReq(t, handler, http.MethodGet, "/"+escapedProject+"/data", nil, map[string]string{
			"Authorization": "Bearer " + token,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /data failed: %d %s", rec.Code, rec.Body.String())
		}
		raw, err := zstd.Decompress(nil, rec.Body.Bytes())
		if err != nil {
			t.Fatalf("zstd decompress /data: %v", err)
		}
		var pb repositorypb.ProjectData
		if err := proto.Unmarshal(raw, &pb); err != nil {
			t.Fatalf("proto unmarshal /data: %v", err)
		}
		return &pb
	}

	anim1Data := fetchData(anim1Token)
	if len(anim1Data.Assets) != 1 || anim1Data.Assets[0].Id != shot1AssetID {
		t.Fatalf("expected anim-1 to see only shot-1 (%s), got %+v", shot1AssetID, anim1Data.Assets)
	}

	// supervisor sup-anim sees both animation shots + own assigned shot-3 (assigned directly),
	// verifying browse_department works without leaking unassigned foreign-dept shots
	supData := fetchData(supToken)
	if len(supData.Assets) != 3 {
		t.Fatalf("expected sup-anim to see 2 anim shots + own assigned lighting shot (3), got %d", len(supData.Assets))
	}

	// verify soft-lock: anim-1 cannot write shot-2 assigned to anim-2 (newer MTime + checkpoint)
	pDB, err = utils.OpenDb(projectPath)
	if err != nil {
		t.Fatalf("reopen project: %v", err)
	}
	ptx, err := pDB.Beginx()
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	writeErr := sync_service.AuthorizeProjectDataWriteWithPolicy(ptx, "anim-1", false, sync_service.ProjectData{
		AssetsCheckpoints: []models.Checkpoint{{
			Id:       "cp-hijack-shot-2",
			AssetId:  shot2AssetID,
			AuthorUID: "anim-1",
			GroupId:  "grp-hijack",
		}},
	}, loadUserPolicy("anim-1"))
	if writeErr == nil {
		t.Fatalf("expected soft-lock error when anim-1 mutates anim-2's shot")
	}

	// seed a checkpoint on shot-1 so latest-checkpoint and qa approve can run end-to-end
	err = repository.CreateNewAssetCheckpoint(ptx, shot1AssetID, "blocking pass", `["abc"]`, "deadbeef", 123456, 4096, "", "anim-1", "", "grp-1", nil)
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	var cpID string
	if err := ptx.Get(&cpID, "SELECT id FROM asset_checkpoint WHERE asset_id = ? LIMIT 1", shot1AssetID); err != nil {
		t.Fatalf("lookup checkpoint id: %v", err)
	}
	if err := ptx.Commit(); err != nil {
		t.Fatalf("commit checkpoint: %v", err)
	}
	pDB.Close()

	// chunk upload & download via R2 mock + readonly capability gating
	encoder, err := kzstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	defer encoder.Close()
	rawChunk := []byte("blend-binary-payload-for-shot-1")
	sum := sha256.Sum256(rawChunk)
	hashHex := hex.EncodeToString(sum[:])
	compressedChunk := encoder.EncodeAll(rawChunk, nil)
	encodedFrame, err := chunk_service.EncodeChunk(chunk_service.Chunk{Hash: hashHex, Data: compressedChunk})
	if err != nil {
		t.Fatalf("encode chunk: %v", err)
	}

	// readonly user blocked on upload & download
	roUploadReq := httptest.NewRequest(http.MethodPost, "/"+escapedProject+"/chunks", bytes.NewReader(encodedFrame))
	roUploadReq.Header.Set("Authorization", "Bearer "+readonlyToken)
	roUploadRec := httptest.NewRecorder()
	handler.ServeHTTP(roUploadRec, roUploadReq)
	if roUploadRec.Code != http.StatusForbidden {
		t.Fatalf("expected readonly chunk upload 403, got %d", roUploadRec.Code)
	}

	// anim-1 uploads chunk -> stored in mock S3 bucket
	upReq := httptest.NewRequest(http.MethodPost, "/"+escapedProject+"/chunks", bytes.NewReader(encodedFrame))
	upReq.Header.Set("Authorization", "Bearer "+anim1Token)
	upRec := httptest.NewRecorder()
	handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("expected chunk upload 200, got %d (%s)", upRec.Code, upRec.Body.String())
	}
	if len(s3Objects) != 1 {
		t.Fatalf("expected 1 object stored in mock R2, got %d", len(s3Objects))
	}

	// readonly user blocked on download
	roDownRec := doJSONReq(t, handler, http.MethodGet, "/"+escapedProject+"/chunks", map[string][]string{"chunks": {hashHex}}, map[string]string{
		"Authorization": "Bearer " + readonlyToken,
	})
	if roDownRec.Code != http.StatusForbidden {
		t.Fatalf("expected readonly chunk download 403, got %d", roDownRec.Code)
	}

	// anim-1 downloads chunk from mock S3
	downRec := doJSONReq(t, handler, http.MethodGet, "/"+escapedProject+"/chunks", map[string][]string{"chunks": {hashHex}}, map[string]string{
		"Authorization": "Bearer " + anim1Token,
	})
	if downRec.Code != http.StatusOK || downRec.Body.Len() == 0 {
		t.Fatalf("expected chunk download 200, got %d", downRec.Code)
	}

	// verify bridge latest-checkpoint & QA approve
	cpRec := doJSONReq(t, handler, http.MethodGet, "/bridge/projects/"+escapedProject+"/shots/shot-1/latest-checkpoint", nil, bridgeHeaders)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("latest-checkpoint failed: %d %s", cpRec.Code, cpRec.Body.String())
	}
	var cpOut map[string]any
	_ = json.Unmarshal(cpRec.Body.Bytes(), &cpOut)
	if cpOut["checkpoint_id"] != cpID {
		t.Fatalf("expected checkpoint %s, got %v", cpID, cpOut)
	}

	qaRec := doJSONReq(t, handler, http.MethodPost, "/bridge/projects/"+escapedProject+"/shots/shot-1/qa", map[string]string{
		"action":        "approve",
		"checkpoint_id": cpID,
	}, bridgeHeaders)
	if qaRec.Code != http.StatusOK {
		t.Fatalf("qa approve failed: %d %s", qaRec.Code, qaRec.Body.String())
	}

	pDB, _ = utils.OpenDb(projectPath)
	var tagCount int
	_ = pDB.Get(&tagCount, `
		SELECT COUNT(*) FROM asset_checkpoint_tag act
		JOIN tag t ON t.id = act.tag_id
		WHERE act.checkpoint_id = ? AND t.name = 'approved'
	`, cpID)
	pDB.Close()
	if tagCount != 1 {
		t.Fatalf("expected checkpoint %s tagged approved, got count=%d", cpID, tagCount)
	}

	// blacklisting/disabling anim-1 revokes existing API token
	banRec := doJSONReq(t, handler, http.MethodPost, "/bridge/users/sync", map[string]any{
		"user_id":      "anim-1",
		"username":     "anim_alice",
		"email":        "alice@stairway.local",
		"active":       false,
		"is_deleted":   true,
		"studio_role":  "artist",
		"project_name": project,
	}, bridgeHeaders)
	if banRec.Code != http.StatusOK {
		t.Fatalf("ban sync failed: %d %s", banRec.Code, banRec.Body.String())
	}

	revokedRec := doJSONReq(t, handler, http.MethodGet, "/projects", nil, map[string]string{
		"Authorization": "Bearer " + anim1Token,
	})
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected disabled user token rejected with 401, got %d", revokedRec.Code)
	}
}
