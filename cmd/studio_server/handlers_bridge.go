package main

import (
	"clustta/internal/auth_service"
	"clustta/internal/chunk_service"
	"clustta/internal/repository"
	"clustta/internal/repository/models"
	"clustta/internal/repository/policy"
	"clustta/internal/server/api_token_service"
	"clustta/internal/studio_users_service"
	"clustta/internal/utils"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"golang.org/x/crypto/bcrypt"
)

var blenderIgnorePatterns = []string{
	".blend1",
	".blend2",
	".blend@",
	"quit.blend",
	"*.crash.txt",
	"__pycache__",
	".DS_Store",
	"Thumbs.db",
	"desktop.ini",
	"*.tmp",
	"*.bak",
}

func loadUserPolicy(userId string) policy.UserPolicy {
	if CONFIG.StudioUsersDB == "" || userId == "" {
		return policy.UserPolicy{UserId: userId, Enforced: false}
	}
	db, err := sqlx.Open("sqlite3", CONFIG.StudioUsersDB)
	if err != nil {
		return policy.UserPolicy{UserId: userId, Enforced: false}
	}
	defer db.Close()

	var row struct {
		DepartmentsJSON  string `db:"departments_json"`
		AllDepartments   bool   `db:"all_departments"`
		BrowseDepartment bool   `db:"browse_department"`
		SoftLockExempt   bool   `db:"soft_lock_exempt"`
	}
	err = db.Get(&row, `
		SELECT departments_json, all_departments, browse_department, soft_lock_exempt
		FROM stairway_user_scope WHERE user_id = ?
	`, userId)
	if err != nil {
		return policy.UserPolicy{UserId: userId, Enforced: false}
	}

	var depts []string
	_ = json.Unmarshal([]byte(row.DepartmentsJSON), &depts)
	deptMap := make(map[string]bool, len(depts))
	for _, d := range depts {
		if normalized := strings.ToLower(strings.TrimSpace(d)); normalized != "" {
			deptMap[normalized] = true
		}
	}

	return policy.UserPolicy{
		UserId:           userId,
		Enforced:         true,
		AllDepartments:   row.AllDepartments,
		Departments:      deptMap,
		BrowseDepartment: row.BrowseDepartment,
		SoftLockExempt:   row.SoftLockExempt,
	}
}

func consumeConnectToken(tx *sqlx.Tx, userId, rawKey string) (bool, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" || userId == "" {
		return false, nil
	}
	sum := sha256.Sum256([]byte(trimmed))
	tokenHash := hex.EncodeToString(sum[:])

	var tokenID string
	now := time.Now().Unix()
	err := tx.Get(&tokenID, `
		SELECT id FROM connect_token
		WHERE user_id = ? AND token_hash = ? AND used_at IS NULL AND expires_at >= ?
	`, userId, tokenHash, now)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	res, err := tx.Exec(`
		UPDATE connect_token SET used_at = ?
		WHERE id = ? AND used_at IS NULL
	`, now, tokenID)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	return affected == 1, nil
}

type bridgeRoleCapabilities struct {
	ViewCollection     bool `json:"view_collection"`
	CreateCollection   bool `json:"create_collection"`
	UpdateCollection   bool `json:"update_collection"`
	DeleteCollection   bool `json:"delete_collection"`
	ViewAsset          bool `json:"view_asset"`
	CreateAsset        bool `json:"create_asset"`
	UpdateAsset        bool `json:"update_asset"`
	DeleteAsset        bool `json:"delete_asset"`
	ViewCheckpoint     bool `json:"view_checkpoint"`
	CreateCheckpoint   bool `json:"create_checkpoint"`
	DeleteCheckpoint   bool `json:"delete_checkpoint"`
	PullChunk          bool `json:"pull_chunk"`
	AssignAsset        bool `json:"assign_asset"`
	UnassignAsset      bool `json:"unassign_asset"`
	ChangeStatus       bool `json:"change_status"`
	SetDoneAsset       bool `json:"set_done_asset"`
	SetRetakeAsset     bool `json:"set_retake_asset"`
	ViewDoneAsset      bool `json:"view_done_asset"`
	ManageDependencies bool `json:"manage_dependencies"`
	ManageShareLinks   bool `json:"manage_share_links"`
	ManageTags         bool `json:"manage_tags"`
}

func (c bridgeRoleCapabilities) toRoleAttributes() models.RoleAttributes {
	return models.RoleAttributes{
		ViewCollection:     c.ViewCollection,
		CreateCollection:   c.CreateCollection,
		UpdateCollection:   c.UpdateCollection,
		DeleteCollection:   c.DeleteCollection,
		ViewAsset:          c.ViewAsset,
		CreateAsset:        c.CreateAsset,
		UpdateAsset:        c.UpdateAsset,
		DeleteAsset:        c.DeleteAsset,
		ViewCheckpoint:     c.ViewCheckpoint,
		CreateCheckpoint:   c.CreateCheckpoint,
		DeleteCheckpoint:   c.DeleteCheckpoint,
		PullChunk:          c.PullChunk,
		AssignAsset:        c.AssignAsset,
		UnassignAsset:      c.UnassignAsset,
		ChangeStatus:       c.ChangeStatus,
		SetDoneAsset:       c.SetDoneAsset,
		SetRetakeAsset:     c.SetRetakeAsset,
		ViewDoneAsset:      c.ViewDoneAsset,
		ManageDependencies: c.ManageDependencies,
		ManageShareLinks:   c.ManageShareLinks,
		ManageTags:         c.ManageTags,
	}
}

type bridgeSyncUserRequest struct {
	UserID           string                  `json:"user_id"`
	Username         string                  `json:"username"`
	FirstName        string                  `json:"first_name"`
	LastName         string                  `json:"last_name"`
	Email            string                  `json:"email"`
	Active           bool                    `json:"active"`
	IsDeleted        bool                    `json:"is_deleted"`
	StudioRole       string                  `json:"studio_role"`
	ProjectName      string                  `json:"project_name"`
	AllDepartments   bool                    `json:"all_departments"`
	Departments      []string                `json:"departments"`
	BrowseDepartment bool                    `json:"browse_department"`
	SoftLockExempt   bool                    `json:"soft_lock_exempt"`
	RoleCapabilities *bridgeRoleCapabilities `json:"role_capabilities"`
}

func normalizeUserStrings(req bridgeSyncUserRequest) (firstName, lastName, username, email string) {
	username = strings.TrimSpace(req.Username)
	if username == "" {
		username = "user_" + req.UserID
	}
	firstName = strings.TrimSpace(req.FirstName)
	if firstName == "" {
		firstName = username
	}
	lastName = strings.TrimSpace(req.LastName)
	if lastName == "" {
		lastName = "-"
	}
	email = strings.TrimSpace(req.Email)
	if email == "" {
		email = req.UserID + "@users.projectstairway.net"
	}
	return firstName, lastName, username, email
}

func BridgeSyncUserHandler(w http.ResponseWriter, r *http.Request) {
	var req bridgeSyncUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		SendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	req.UserID = strings.TrimSpace(req.UserID)
	if req.UserID == "" {
		SendErrorResponse(w, "user_id is required", http.StatusBadRequest)
		return
	}

	firstName, lastName, username, email := normalizeUserStrings(req)
	studioRoleName := "user"
	if strings.EqualFold(strings.TrimSpace(req.StudioRole), studioAdminRole) {
		studioRoleName = studioAdminRole
	}

	db, err := sqlx.Open("sqlite3", CONFIG.StudioUsersDB)
	if err != nil {
		SendErrorResponse(w, "Error opening users database", http.StatusInternalServerError)
		return
	}
	defer db.Close()

	tx, err := db.Beginx()
	if err != nil {
		SendErrorResponse(w, "Error starting transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	role, err := studio_users_service.GetOrCreateRole(tx, studioRoleName)
	if err != nil {
		SendErrorResponse(w, "Error resolving studio role", http.StatusInternalServerError)
		return
	}

	var existingID string
	err = tx.Get(&existingID, "SELECT id FROM user WHERE id = ?", req.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		// random unusable hash ensures login stays gated by single-use Connect Keys
		unusableSecret := make([]byte, 32)
		_, _ = rand.Read(unusableSecret)
		hashed, hashErr := bcrypt.GenerateFromPassword(unusableSecret, bcrypt.DefaultCost)
		if hashErr != nil {
			SendErrorResponse(w, "Error hashing placeholder credential", http.StatusInternalServerError)
			return
		}
		_, err = tx.Exec(`
			INSERT INTO user (id, mtime, first_name, last_name, username, email, password, active, is_deleted, role_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, req.UserID, time.Now().Unix(), firstName, lastName, username, email, string(hashed), req.Active, req.IsDeleted, role.Id)
	} else if err == nil {
		_, err = tx.Exec(`
			UPDATE user
			SET mtime = ?, first_name = ?, last_name = ?, username = ?, email = ?, active = ?, is_deleted = ?, role_id = ?
			WHERE id = ?
		`, time.Now().Unix(), firstName, lastName, username, email, req.Active, req.IsDeleted, role.Id, req.UserID)
	}
	if err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to save studio user: %v", err), http.StatusInternalServerError)
		return
	}

	cleanDepts := make([]string, 0, len(req.Departments))
	for _, d := range req.Departments {
		if norm := strings.ToLower(strings.TrimSpace(d)); norm != "" {
			cleanDepts = append(cleanDepts, norm)
		}
	}
	deptsJSON, _ := json.Marshal(cleanDepts)
	_, err = tx.Exec(`
		INSERT INTO stairway_user_scope (user_id, departments_json, all_departments, browse_department, soft_lock_exempt, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			departments_json = excluded.departments_json,
			all_departments = excluded.all_departments,
			browse_department = excluded.browse_department,
			soft_lock_exempt = excluded.soft_lock_exempt,
			updated_at = excluded.updated_at
	`, req.UserID, string(deptsJSON), req.AllDepartments, req.BrowseDepartment, req.SoftLockExempt, time.Now().Unix())
	if err != nil {
		SendErrorResponse(w, "Failed to update user scope", http.StatusInternalServerError)
		return
	}

	if err := tx.Commit(); err != nil {
		SendErrorResponse(w, "Failed to commit user sync", http.StatusInternalServerError)
		return
	}

	if !req.Active || req.IsDeleted {
		_ = api_token_service.DeleteUserTokens(db, req.UserID)
		_, _ = db.Exec("DELETE FROM connect_token WHERE user_id = ?", req.UserID)
		_, _ = db.Exec("DELETE FROM studio_project_user WHERE user_id = ?", req.UserID)
	}

	if strings.TrimSpace(req.ProjectName) != "" {
		if err := syncUserIntoProject(req, firstName, lastName, username, email, db); err != nil {
			SendErrorResponse(w, fmt.Sprintf("Synced studio user but failed project role sync: %v", err), http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"user_id": req.UserID, "synced": true})
}

func syncUserIntoProject(req bridgeSyncUserRequest, firstName, lastName, username, email string, usersDB *sqlx.DB) error {
	projectPath, err := safeProjectPath(CONFIG.ProjectsDir, req.ProjectName)
	if err != nil || !utils.FileExists(projectPath) {
		return nil
	}
	pDB, err := utils.OpenDb(projectPath)
	if err != nil {
		return err
	}
	defer pDB.Close()

	ptx, err := pDB.Beginx()
	if err != nil {
		return err
	}
	defer ptx.Rollback()

	if !req.Active || req.IsDeleted {
		_, _ = ptx.Exec("DELETE FROM user WHERE id = ?", req.UserID)
		_ = utils.SetProjectSyncToken(ptx, utils.GenerateToken())
		return ptx.Commit()
	}

	var targetRole models.Role
	if req.AllDepartments && strings.EqualFold(req.StudioRole, studioAdminRole) {
		targetRole, err = repository.GetRoleByName(ptx, "admin")
	} else {
		roleName := "stairway-" + req.UserID
		caps := models.RoleAttributes{
			ViewCheckpoint:   true,
			CreateCheckpoint: true,
			PullChunk:        true,
			ChangeStatus:     true,
		}
		if req.RoleCapabilities != nil {
			caps = req.RoleCapabilities.toRoleAttributes()
		}
		existingRole, roleErr := repository.GetRoleByName(ptx, roleName)
		if roleErr == nil {
			targetRole, err = repository.UpdateRole(ptx, existingRole.Id, roleName, caps)
		} else {
			targetRole, err = repository.CreateRole(ptx, "", roleName, caps)
		}
	}
	if err != nil {
		return err
	}

	_, err = repository.GetUser(ptx, req.UserID)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		_, err = repository.AddKnownUser(ptx, req.UserID, email, username, firstName, lastName, targetRole.Id, nil, false)
	} else {
		_, err = ptx.Exec(`
			UPDATE user
			SET first_name = ?, last_name = ?, username = ?, email = ?, role_id = ?, mtime = unixepoch()
			WHERE id = ?
		`, firstName, lastName, username, email, targetRole.Id, req.UserID)
	}
	if err != nil {
		return err
	}

	if err := utils.SetProjectSyncToken(ptx, utils.GenerateToken()); err != nil {
		return err
	}
	if err := ptx.Commit(); err != nil {
		return err
	}

	_, _ = usersDB.Exec(
		"INSERT OR IGNORE INTO studio_project_user (project_name, user_id, added_at) VALUES (?, ?, ?)",
		req.ProjectName, req.UserID, time.Now().Unix(),
	)
	return nil
}

func BridgeCreateConnectKeyHandler(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("user_id"))
	if userID == "" {
		SendErrorResponse(w, "user_id is required", http.StatusBadRequest)
		return
	}

	db, err := sqlx.Open("sqlite3", CONFIG.StudioUsersDB)
	if err != nil {
		SendErrorResponse(w, "Error opening users database", http.StatusInternalServerError)
		return
	}
	defer db.Close()

	var user struct {
		Id        string `db:"id"`
		Username  string `db:"username"`
		Email     string `db:"email"`
		Active    bool   `db:"active"`
		IsDeleted bool   `db:"is_deleted"`
	}
	if err := db.Get(&user, "SELECT id, username, email, active, is_deleted FROM user WHERE id = ?", userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			SendErrorResponse(w, "User not found", http.StatusNotFound)
			return
		}
		SendErrorResponse(w, "Failed to look up user", http.StatusInternalServerError)
		return
	}
	if !user.Active || user.IsDeleted {
		SendErrorResponse(w, "User account is inactive", http.StatusForbidden)
		return
	}

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		SendErrorResponse(w, "Failed to generate key", http.StatusInternalServerError)
		return
	}
	connectKey := "stwy_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(connectKey))
	hash := hex.EncodeToString(sum[:])

	now := time.Now().Unix()
	expiresAt := now + 300

	_, _ = db.Exec("DELETE FROM connect_token WHERE user_id = ? AND used_at IS NULL", user.Id)
	_, err = db.Exec(`
		INSERT INTO connect_token (id, token_hash, user_id, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?)
	`, uuid.NewString(), hash, user.Id, now, expiresAt)
	if err != nil {
		SendErrorResponse(w, "Failed to store connect key", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"user_id":     user.Id,
		"username":    user.Username,
		"email":       user.Email,
		"connect_key": connectKey,
		"expires_at":  expiresAt,
		"studio_url":  CONFIG.ServerURL,
	})
}

type bootstrapRequest struct {
	AdminUserID string `json:"admin_user_id"`
	StorageMode string `json:"storage_mode"`
}

func BridgeBootstrapProjectHandler(w http.ResponseWriter, r *http.Request) {
	projectName := r.PathValue("project")
	projectPath, err := safeProjectPath(CONFIG.ProjectsDir, projectName)
	if err != nil {
		SendErrorResponse(w, "Invalid project name", http.StatusBadRequest)
		return
	}

	var req bootstrapRequest
	if r.Body != nil {
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
			SendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
			return
		}
	}

	usersDB, err := sqlx.Open("sqlite3", CONFIG.StudioUsersDB)
	if err != nil {
		SendErrorResponse(w, "Failed to open users database", http.StatusInternalServerError)
		return
	}
	defer usersDB.Close()

	var admin struct {
		Id        string `db:"id"`
		FirstName string `db:"first_name"`
		LastName  string `db:"last_name"`
		Username  string `db:"username"`
		Email     string `db:"email"`
	}
	if req.AdminUserID != "" {
		err = usersDB.Get(&admin, "SELECT id, first_name, last_name, username, email FROM user WHERE id = ?", req.AdminUserID)
	} else {
		err = usersDB.Get(&admin, `
			SELECT u.id, u.first_name, u.last_name, u.username, u.email
			FROM user u JOIN role r ON r.id = u.role_id
			WHERE r.name = 'admin' AND u.active = 1 AND u.is_deleted = 0
			ORDER BY u.added_at ASC LIMIT 1
		`)
	}
	if err != nil {
		SendErrorResponse(w, "Admin studio user required to bootstrap project", http.StatusBadRequest)
		return
	}

	storageMode := strings.TrimSpace(req.StorageMode)
	if storageMode == "" {
		if chunk_service.ObjectStorageAvailable() {
			storageMode = chunk_service.StorageModeObjectStorage
		} else {
			storageMode = chunk_service.StorageModeCompact
		}
	}
	if err := chunk_service.ValidateStorageMode(storageMode); err != nil {
		SendErrorResponse(w, err.Error(), http.StatusBadRequest)
		return
	}

	created := false
	if !utils.FileExists(projectPath) {
		_, err := repository.CreateProject(projectPath, "", "", "No Template", "", auth_service.User{
			Id:        admin.Id,
			FirstName: admin.FirstName,
			LastName:  admin.LastName,
			Username:  admin.Username,
			Email:     admin.Email,
		})
		if err != nil {
			removeProjectDatabaseFiles(projectPath)
			SendErrorResponse(w, fmt.Sprintf("Failed to create project: %v", err), http.StatusInternalServerError)
			return
		}
		created = true
	}

	pDB, err := utils.OpenDb(projectPath)
	if err != nil {
		SendErrorResponse(w, "Failed to open project database", http.StatusInternalServerError)
		return
	}
	defer pDB.Close()

	ptx, err := pDB.Beginx()
	if err != nil {
		SendErrorResponse(w, "Failed to start project transaction", http.StatusInternalServerError)
		return
	}
	defer ptx.Rollback()

	if created {
		if err := chunk_service.SetProjectStorageMode(ptx, storageMode); err != nil {
			SendErrorResponse(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if err := seedProjectScaffold(ptx); err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to seed project structure: %v", err), http.StatusInternalServerError)
		return
	}
	_ = utils.SetProjectSyncToken(ptx, utils.GenerateToken())
	if err := ptx.Commit(); err != nil {
		SendErrorResponse(w, "Failed to commit project bootstrap", http.StatusInternalServerError)
		return
	}

	_, _ = usersDB.Exec(
		"INSERT OR IGNORE INTO studio_project_user (project_name, user_id, added_at) VALUES (?, ?, ?)",
		projectName, admin.Id, time.Now().Unix(),
	)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"project":      projectName,
		"created":      created,
		"storage_mode": storageMode,
	})
}

func seedProjectScaffold(tx *sqlx.Tx) error {
	assetTypes := []struct{ name, icon string }{
		{"Concept Art", "image"},
		{"3D Modelling", "cube"},
		{"Rigging", "bone"},
		{"Surface Texture Art", "palette"},
		{"Layout", "layout"},
		{"Animation", "film"},
		{"VFX", "sparkles"},
		{"Lighting", "sun"},
		{"Video Editing", "scissors"},
		{"Sound Design", "volume"},
		{"Voice Acting", "mic"},
	}
	for _, at := range assetTypes {
		if _, err := repository.GetOrCreateAssetType(tx, at.name, at.icon); err != nil {
			return err
		}
	}

	if _, err := repository.GetOrCreateTag(tx, "approved"); err != nil {
		return err
	}

	paths := []struct {
		path   string
		shared bool
	}{
		{"Common", true},
		{"Pre-Production", false},
		{"Assets", false},
		{"Assets/Characters", false},
		{"Assets/Environments", false},
		{"Assets/Props", false},
		{"Shots", false},
		{"Post-Production", false},
		{"Post-Production/Editorial", false},
		{"Post-Production/Audio", false},
	}
	for _, entry := range paths {
		col, _, err := repository.GetOrCreateCollection(tx, entry.path)
		if err != nil {
			return err
		}
		if entry.shared && !col.IsShared {
			if err := repository.ChangeIsShared(tx, col.Id, true); err != nil {
				return err
			}
		}
	}

	return utils.SetProjectIgnoreList(tx, blenderIgnorePatterns)
}

type bridgeSyncShotRequest struct {
	ShotID           string `json:"shot_id"`
	ShotCode         string `json:"shot_code"`
	SceneNumber      int    `json:"scene_number"`
	ShotType         string `json:"shot_type"`
	DepartmentSlug   string `json:"department_slug"`
	AssetName        string `json:"asset_name"`
	Extension        string `json:"extension"`
	Description      string `json:"description"`
	AssigneeID       string `json:"assignee_id"`
	AssignerID       string `json:"assigner_id"`
	StatusName       string `json:"status_name"`
	TemplateAssetID  string `json:"template_asset_id"`
	CollectionPrefix string `json:"collection_path"`
}

func shotTargetFolder(req bridgeSyncShotRequest) string {
	if custom := strings.Trim(strings.TrimSpace(req.CollectionPrefix), "/"); custom != "" {
		return custom
	}
	sceneDir := fmt.Sprintf("Scene_%02d", req.SceneNumber)
	code := strings.TrimSpace(req.ShotCode)
	switch strings.ToLower(strings.TrimSpace(req.DepartmentSlug)) {
	case policy.DeptArtAndWriting:
		return "Pre-Production/" + code
	case policy.DeptAssets:
		return "Assets/" + code
	case policy.DeptPostProduction:
		if strings.EqualFold(req.ShotType, "sound_design") || strings.EqualFold(req.ShotType, "voice_acting") {
			return "Post-Production/Audio/" + code
		}
		return "Post-Production/Editorial/" + code
	default:
		return "Shots/" + sceneDir + "/" + code
	}
}

func shotAssetTypeName(shotType string) string {
	switch strings.ToLower(strings.TrimSpace(shotType)) {
	case "concept_art":
		return "Concept Art"
	case "3d_modelling":
		return "3D Modelling"
	case "rigging":
		return "Rigging"
	case "surface_texture_art":
		return "Surface Texture Art"
	case "animation":
		return "Animation"
	case "lighting":
		return "Lighting"
	case "vfx":
		return "VFX"
	case "video_editing":
		return "Video Editing"
	case "sound_design":
		return "Sound Design"
	case "voice_acting":
		return "Voice Acting"
	default:
		return "Animation"
	}
}

func defaultExtForShotType(shotType string) string {
	switch strings.ToLower(strings.TrimSpace(shotType)) {
	case "concept_art":
		return ".png"
	case "sound_design", "voice_acting":
		return ".wav"
	default:
		return ".blend"
	}
}

func resolveStatusByName(tx *sqlx.Tx, name string) (models.Status, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		norm = "todo"
	}
	var st models.Status
	err := tx.Get(&st, `
		SELECT * FROM status
		WHERE LOWER(name) = ? OR LOWER(short_name) = ?
		LIMIT 1
	`, norm, norm)
	return st, err
}

func BridgeSyncShotHandler(w http.ResponseWriter, r *http.Request) {
	projectName := r.PathValue("project")
	projectPath, err := safeProjectPath(CONFIG.ProjectsDir, projectName)
	if err != nil || !utils.FileExists(projectPath) {
		SendErrorResponse(w, "Project not found", http.StatusNotFound)
		return
	}

	var req bridgeSyncShotRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		SendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.ShotID) == "" || strings.TrimSpace(req.ShotCode) == "" {
		SendErrorResponse(w, "shot_id and shot_code are required", http.StatusBadRequest)
		return
	}

	pDB, err := utils.OpenDb(projectPath)
	if err != nil {
		SendErrorResponse(w, "Failed to open project database", http.StatusInternalServerError)
		return
	}
	defer pDB.Close()

	ptx, err := pDB.Beginx()
	if err != nil {
		SendErrorResponse(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer ptx.Rollback()

	folderPath := shotTargetFolder(req)
	col, _, err := repository.GetOrCreateCollection(ptx, folderPath)
	if err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to create folder %s: %v", folderPath, err), http.StatusInternalServerError)
		return
	}

	atName := shotAssetTypeName(req.ShotType)
	at, err := repository.GetOrCreateAssetType(ptx, atName, "cube")
	if err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to resolve asset type: %v", err), http.StatusInternalServerError)
		return
	}

	st, err := resolveStatusByName(ptx, req.StatusName)
	if err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to resolve status %q: %v", req.StatusName, err), http.StatusBadRequest)
		return
	}

	existingMapping, mapLookupErr := repository.GetAssetMappingByExternalId(ptx, "stairway", req.ShotID)
	if mapLookupErr != nil && !errors.Is(mapLookupErr, sql.ErrNoRows) {
		SendErrorResponse(w, "Failed to look up shot mapping", http.StatusInternalServerError)
		return
	}
	mappedAssetID := strings.TrimSpace(existingMapping.AssetId)

	assetName := strings.TrimSpace(req.AssetName)
	if assetName == "" {
		assetName = fmt.Sprintf("%s_%s", req.ShotCode, strings.ToLower(strings.TrimSpace(req.ShotType)))
	}
	ext := strings.TrimSpace(req.Extension)
	if ext == "" {
		ext = defaultExtForShotType(req.ShotType)
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}

	if mappedAssetID == "" {
		existing, findErr := repository.GetAssetByName(ptx, assetName, col.Id, ext)
		if findErr == nil {
			mappedAssetID = existing.Id
		} else {
			mappedAssetID = uuid.NewString()
			_, err = ptx.Exec(`
				INSERT INTO asset (
					id, created_at, mtime, name, description, extension,
					is_resource, is_link, pointer, status_id, asset_type_id,
					collection_id, assignee_id, assigner_id, preview_id, trashed, synced
				) VALUES (?, ?, ?, ?, ?, ?, 0, 0, '', ?, ?, ?, ?, ?, '', 0, 0)
			`, mappedAssetID, utils.GetCurrentTime(), utils.GetEpochTime(), assetName, req.Description, ext,
				st.Id, at.Id, col.Id, strings.TrimSpace(req.AssigneeID), strings.TrimSpace(req.AssignerID))
			if err != nil {
				SendErrorResponse(w, fmt.Sprintf("Failed to create shot asset: %v", err), http.StatusInternalServerError)
				return
			}

			if req.TemplateAssetID != "" {
				var tpl models.Checkpoint
				if cpErr := ptx.Get(&tpl, `
					SELECT * FROM asset_checkpoint
					WHERE asset_id = ? AND trashed = 0
					ORDER BY created_at DESC LIMIT 1
				`, req.TemplateAssetID); cpErr == nil && tpl.Chunks != "" {
					cpID := uuid.NewString()
					groupID := uuid.NewString()
					author := req.AssignerID
					if author == "" {
						author = tpl.AuthorUID
					}
					_, _ = ptx.Exec(`
						INSERT INTO asset_checkpoint (
							id, created_at, mtime, asset_id, xxhash_checksum,
							time_modified, file_size, chunks, comment, author_id,
							group_id, preview_id, trashed, synced
						) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'initial template', ?, ?, '', 0, 0)
					`, cpID, utils.GetCurrentTime(), utils.GetEpochTime(), mappedAssetID, tpl.XXHashChecksum,
						tpl.TimeModified, tpl.FileSize, tpl.Chunks, author, groupID)
				}
			}
		}

		nowISO := utils.GetCurrentTime()
		if errors.Is(mapLookupErr, sql.ErrNoRows) {
			_, mapErr := repository.CreateAssetMapping(ptx, "stairway", req.ShotID, assetName, col.Id, req.ShotType, req.StatusName, "[]", "{}", mappedAssetID, "", nowISO)
			if mapErr != nil {
				SendErrorResponse(w, fmt.Sprintf("Failed to save shot mapping: %v", mapErr), http.StatusInternalServerError)
				return
			}
		} else {
			_, mapErr := repository.UpdateAssetMapping(ptx, existingMapping.Id, assetName, col.Id, req.ShotType, req.StatusName, "[]", "{}", mappedAssetID, existingMapping.LastPushedCheckpointId, nowISO)
			if mapErr != nil {
				SendErrorResponse(w, fmt.Sprintf("Failed to update shot mapping: %v", mapErr), http.StatusInternalServerError)
				return
			}
		}
	}

	if err := repository.UpdateAssignation(ptx, mappedAssetID, strings.TrimSpace(req.AssigneeID), strings.TrimSpace(req.AssignerID)); err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to update assignee: %v", err), http.StatusInternalServerError)
		return
	}
	if err := repository.UpdateStatus(ptx, mappedAssetID, st.Id); err != nil {
		SendErrorResponse(w, fmt.Sprintf("Failed to update status: %v", err), http.StatusInternalServerError)
		return
	}

	if err := utils.SetProjectSyncToken(ptx, utils.GenerateToken()); err != nil {
		SendErrorResponse(w, "Failed to bump sync token", http.StatusInternalServerError)
		return
	}
	if err := ptx.Commit(); err != nil {
		SendErrorResponse(w, "Failed to commit shot sync", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"asset_id":        mappedAssetID,
		"collection_path": "/" + filepath.ToSlash(folderPath) + "/",
		"assignee_id":     strings.TrimSpace(req.AssigneeID),
		"status_id":       st.Id,
	})
}

func BridgeLatestShotCheckpointHandler(w http.ResponseWriter, r *http.Request) {
	projectName := r.PathValue("project")
	shotID := strings.TrimSpace(r.PathValue("shot_id"))
	projectPath, err := safeProjectPath(CONFIG.ProjectsDir, projectName)
	if err != nil || !utils.FileExists(projectPath) {
		SendErrorResponse(w, "Project not found", http.StatusNotFound)
		return
	}

	pDB, err := utils.OpenDb(projectPath)
	if err != nil {
		SendErrorResponse(w, "Failed to open project database", http.StatusInternalServerError)
		return
	}
	defer pDB.Close()

	var assetID string
	if err := pDB.Get(&assetID, `
		SELECT asset_id FROM integration_asset_mapping
		WHERE integration_id = 'stairway' AND external_id = ?
	`, shotID); err != nil {
		SendErrorResponse(w, "Mapped Clustta shot not found", http.StatusNotFound)
		return
	}

	var cp struct {
		Id        string `db:"id" json:"checkpoint_id"`
		AssetId   string `db:"asset_id" json:"asset_id"`
		Checksum  string `db:"xxhash_checksum" json:"xxhash_checksum"`
		FileSize  int    `db:"file_size" json:"file_size"`
		Comment   string `db:"comment" json:"comment"`
		AuthorId  string `db:"author_id" json:"author_id"`
		CreatedAt string `db:"created_at" json:"created_at"`
	}
	err = pDB.Get(&cp, `
		SELECT id, asset_id, xxhash_checksum, file_size, comment, author_id, created_at
		FROM asset_checkpoint
		WHERE asset_id = ? AND trashed = 0
		ORDER BY created_at DESC, mtime DESC LIMIT 1
	`, assetID)
	if err != nil {
		SendErrorResponse(w, "No checkpoint found for shot", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cp)
}

func BridgeQaShotHandler(w http.ResponseWriter, r *http.Request) {
	projectName := r.PathValue("project")
	shotID := strings.TrimSpace(r.PathValue("shot_id"))
	projectPath, err := safeProjectPath(CONFIG.ProjectsDir, projectName)
	if err != nil || !utils.FileExists(projectPath) {
		SendErrorResponse(w, "Project not found", http.StatusNotFound)
		return
	}

	var body struct {
		Action       string `json:"action"`
		CheckpointID string `json:"checkpoint_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		SendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	var targetStatusName string
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "approve":
		targetStatusName = "done"
	case "retake":
		targetStatusName = "retake"
	default:
		SendErrorResponse(w, "action must be 'approve' or 'retake'", http.StatusBadRequest)
		return
	}

	pDB, err := utils.OpenDb(projectPath)
	if err != nil {
		SendErrorResponse(w, "Failed to open project database", http.StatusInternalServerError)
		return
	}
	defer pDB.Close()

	ptx, err := pDB.Beginx()
	if err != nil {
		SendErrorResponse(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer ptx.Rollback()

	var assetID string
	if err := ptx.Get(&assetID, `
		SELECT asset_id FROM integration_asset_mapping
		WHERE integration_id = 'stairway' AND external_id = ?
	`, shotID); err != nil {
		SendErrorResponse(w, "Mapped Clustta shot not found", http.StatusNotFound)
		return
	}

	st, err := resolveStatusByName(ptx, targetStatusName)
	if err != nil {
		SendErrorResponse(w, "Target status not found", http.StatusInternalServerError)
		return
	}
	if err := repository.UpdateStatus(ptx, assetID, st.Id); err != nil {
		SendErrorResponse(w, "Failed to update shot status", http.StatusInternalServerError)
		return
	}

	if targetStatusName == "done" && strings.TrimSpace(body.CheckpointID) != "" {
		tag, err := repository.GetOrCreateTag(ptx, "approved")
		if err != nil {
			SendErrorResponse(w, "Failed to resolve approved tag", http.StatusInternalServerError)
			return
		}
		err = repository.SaveAssetCheckpointTag(ptx, models.AssetCheckpointTag{
			Id:           uuid.NewString(),
			MTime:        int64(time.Now().Unix()),
			AssetId:      assetID,
			TagId:        tag.Id,
			CheckpointId: strings.TrimSpace(body.CheckpointID),
		})
		if err != nil {
			SendErrorResponse(w, fmt.Sprintf("Failed to tag checkpoint approved: %v", err), http.StatusBadRequest)
			return
		}
	}

	_ = utils.SetProjectSyncToken(ptx, utils.GenerateToken())
	if err := ptx.Commit(); err != nil {
		SendErrorResponse(w, "Failed to commit QA review", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"asset_id": assetID,
		"status":   targetStatusName,
	})
}
