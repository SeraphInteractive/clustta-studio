package sync_service

import (
	"path/filepath"
	"testing"

	"clustta/internal/repository"
	"clustta/internal/repository/models"
	"clustta/internal/repository/policy"
	"clustta/internal/repository/repositorypb"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func seedDepartmentFixture(t *testing.T) *sqlx.DB {
	t.Helper()
	db, err := sqlx.Open("sqlite3", filepath.Join(t.TempDir(), "stairway.clst"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	_, err = db.Exec(repository.ProjectSchema)
	require.NoError(t, err)

	_, err = db.Exec(`
		INSERT INTO config (name, value, mtime) VALUES
			('project_id', 'proj-stairway', 1),
			('working_dir', '/tmp/stairway', 1);
		INSERT INTO status (id, mtime, name, short_name, color) VALUES
			('st-todo', 1, 'todo', 'Todo', '#cccccc'),
			('st-done', 1, 'done', 'Done', '#00ff00');
		INSERT INTO collection_type (id, mtime, name, icon) VALUES
			('ct-generic', 1, 'generic', 'folder');
		INSERT INTO asset_type (id, mtime, name, icon) VALUES
			('at-anim', 1, 'Animation', 'anim'),
			('at-light', 1, 'Lighting', 'light'),
			('at-rig', 1, 'Rigging', 'rig'),
			('at-sound', 1, 'Sound Design', 'sound');
		INSERT INTO dependency_type (id, mtime, name) VALUES ('dt-link', 1, 'linked');

		INSERT INTO role (id, mtime, name, view_asset, view_collection, view_checkpoint, create_checkpoint, pull_chunk, change_status)
		VALUES ('role-contrib', 1, 'contributor', 0, 0, 1, 1, 1, 1);

		INSERT INTO role (id, mtime, name, view_asset, view_collection, create_collection, update_collection, create_asset, update_asset, view_checkpoint, create_checkpoint, pull_chunk, assign_asset, unassign_asset, change_status, set_done_asset, set_retake_asset, view_done_asset, manage_dependencies)
		VALUES ('role-sup', 1, 'supervisor', 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);

		INSERT INTO role (id, mtime, name, view_asset, view_collection, create_collection, update_collection, delete_collection, create_asset, update_asset, delete_asset, view_checkpoint, create_checkpoint, delete_checkpoint, pull_chunk, assign_asset, unassign_asset, change_status, set_done_asset, set_retake_asset, view_done_asset, manage_dependencies)
		VALUES ('role-admin', 1, 'admin', 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);

		INSERT INTO user (id, mtime, added_at, first_name, last_name, username, email, role_id) VALUES
			('u-contrib', 1, '2026-01-01', 'Alex', 'Anim', 'alex', 'alex@example.com', 'role-contrib'),
			('u-other', 1, '2026-01-01', 'Bea', 'Anim', 'bea', 'bea@example.com', 'role-contrib'),
			('u-sup-anim', 1, '2026-01-01', 'Sam', 'Sup', 'sam', 'sam@example.com', 'role-sup'),
			('u-admin', 1, '2026-01-01', 'Dir', 'Admin', 'dir', 'dir@example.com', 'role-admin');

		INSERT INTO collection (id, created_at, mtime, name, description, collection_type_id, parent_id, is_shared) VALUES
			('col-common', '2026-01-01', 1, 'Common', '', 'ct-generic', '', 1),
			('col-assets', '2026-01-01', 1, 'Assets', '', 'ct-generic', '', 0),
			('col-hero', '2026-01-01', 1, 'Hero', '', 'ct-generic', 'col-assets', 0),
			('col-shots', '2026-01-01', 1, 'Shots', '', 'ct-generic', '', 0),
			('col-sc01', '2026-01-01', 1, 'Scene_01', '', 'ct-generic', 'col-shots', 0),
			('col-sh010', '2026-01-01', 1, 'SH010', '', 'ct-generic', 'col-sc01', 0),
			('col-sh020', '2026-01-01', 1, 'SH020', '', 'ct-generic', 'col-sc01', 0),
			('col-post', '2026-01-01', 1, 'Post-Production', '', 'ct-generic', '', 0);

		INSERT INTO asset (id, created_at, mtime, name, extension, status_id, asset_type_id, collection_id, assignee_id) VALUES
			('a-tpl', '2026-01-01', 1, 'startup_24fps', '.blend', 'st-done', 'at-anim', 'col-common', ''),
			('a-rig', '2026-01-01', 1, 'hero_rig', '.blend', 'st-done', 'at-rig', 'col-hero', ''),
			('a-unlinked-rig', '2026-01-01', 1, 'villain_rig', '.blend', 'st-done', 'at-rig', 'col-hero', ''),
			('a-sh010-anim', '2026-01-01', 1, 'SH010_anim', '.blend', 'st-todo', 'at-anim', 'col-sh010', 'u-contrib'),
			('a-sh010-light', '2026-01-01', 1, 'SH010_light', '.blend', 'st-todo', 'at-light', 'col-sh010', ''),
			('a-sh020-anim', '2026-01-01', 1, 'SH020_anim', '.blend', 'st-todo', 'at-anim', 'col-sh020', 'u-other'),
			('a-post-mix', '2026-01-01', 1, 'ep01_mix', '.wav', 'st-todo', 'at-sound', 'col-post', '');

		INSERT INTO asset_dependency (id, mtime, asset_id, dependency_id, dependency_type_id, resolution_mode)
		VALUES ('dep-1', 1, 'a-sh010-anim', 'a-rig', 'dt-link', 'floating');
	`)
	require.NoError(t, err)
	return db
}

func loadVisibleIDs(t *testing.T, tx *sqlx.Tx, userID string, pol policy.UserPolicy) (map[string]bool, map[string]bool) {
	t.Helper()
	raw, err := LoadUserDataPbWithPolicy(tx, userID, pol)
	require.NoError(t, err)

	var pb repositorypb.ProjectData
	require.NoError(t, proto.Unmarshal(raw, &pb))

	assets := map[string]bool{}
	for _, a := range pb.Assets {
		assets[a.Id] = true
	}
	cols := map[string]bool{}
	for _, c := range pb.Collections {
		cols[c.Id] = true
	}
	return assets, cols
}

func TestDepartmentVisibilityAndSoftLock(t *testing.T) {
	db := seedDepartmentFixture(t)
	tx := db.MustBegin()
	defer tx.Rollback()

	contribPol := policy.UserPolicy{
		UserId:         "u-contrib",
		Enforced:       true,
		Departments:    map[string]bool{policy.DeptAnimation: true},
		SoftLockExempt: false,
	}
	supPol := policy.UserPolicy{
		UserId:           "u-sup-anim",
		Enforced:         true,
		Departments:      map[string]bool{policy.DeptAnimation: true},
		BrowseDepartment: true,
		SoftLockExempt:   true,
	}
	adminPol := policy.UserPolicy{
		UserId:         "u-admin",
		Enforced:       true,
		AllDepartments: true,
		SoftLockExempt: true,
	}

	// contributor only sees own claimed shot, recursive rig dep, and Common
	cAssets, cCols := loadVisibleIDs(t, tx, "u-contrib", contribPol)
	require.True(t, cAssets["a-sh010-anim"])
	require.True(t, cAssets["a-rig"])
	require.True(t, cAssets["a-tpl"])
	require.False(t, cAssets["a-sh020-anim"])
	require.False(t, cAssets["a-sh010-light"])
	require.False(t, cAssets["a-unlinked-rig"])
	require.False(t, cAssets["a-post-mix"])
	require.False(t, cCols["col-post"])

	// animation supervisor sees all animation shots + linked deps, never lighting/sound/unlinked assets
	sAssets, sCols := loadVisibleIDs(t, tx, "u-sup-anim", supPol)
	require.True(t, sAssets["a-sh010-anim"])
	require.True(t, sAssets["a-sh020-anim"])
	require.True(t, sAssets["a-rig"])
	require.True(t, sAssets["a-tpl"])
	require.False(t, sAssets["a-sh010-light"])
	require.False(t, sAssets["a-unlinked-rig"])
	require.False(t, sAssets["a-post-mix"])
	require.False(t, sCols["col-post"])

	// admin sees every department
	aAssets, aCols := loadVisibleIDs(t, tx, "u-admin", adminPol)
	require.True(t, aAssets["a-sh010-light"])
	require.True(t, aAssets["a-post-mix"])
	require.True(t, aCols["col-post"])

	// contributor can checkpoint own claimed shot
	okPush := ProjectData{
		AssetsCheckpoints: []models.Checkpoint{{
			Id: "cp-own", MTime: 2, AssetId: "a-sh010-anim", Comment: "pass 1", AuthorUID: "u-contrib",
		}},
	}
	require.NoError(t, AuthorizeProjectDataWriteWithPolicy(tx, "u-contrib", false, okPush, contribPol))

	// contributor cannot checkpoint someone else's shot or a dependency rig
	otherShotPush := ProjectData{
		AssetsCheckpoints: []models.Checkpoint{{
			Id: "cp-other", MTime: 2, AssetId: "a-sh020-anim", Comment: "hijack", AuthorUID: "u-contrib",
		}},
	}
	require.Error(t, AuthorizeProjectDataWriteWithPolicy(tx, "u-contrib", false, otherShotPush, contribPol))

	rigPush := ProjectData{
		AssetsCheckpoints: []models.Checkpoint{{
			Id: "cp-rig", MTime: 2, AssetId: "a-rig", Comment: "bad", AuthorUID: "u-contrib",
		}},
	}
	require.Error(t, AuthorizeProjectDataWriteWithPolicy(tx, "u-contrib", false, rigPush, contribPol))

	// contributor cannot delete checkpoints
	deletePush := ProjectData{
		Tombs: []repository.Tomb{{Id: "cp-own", TableName: "asset_checkpoint"}},
	}
	require.Error(t, AuthorizeProjectDataWriteWithPolicy(tx, "u-contrib", false, deletePush, contribPol))

	// animation supervisor can create Animation shots inside Shots, but cannot create Lighting or Post-Production assets
	supAnimCreate := ProjectData{
		Assets: []models.Asset{{
			Id: "a-sh030-anim", MTime: 2, Name: "SH030_anim", Extension: ".blend", StatusId: "st-todo", AssetTypeId: "at-anim", CollectionId: "col-sc01",
		}},
	}
	require.NoError(t, AuthorizeProjectDataWriteWithPolicy(tx, "u-sup-anim", false, supAnimCreate, supPol))

	supCrossDept := ProjectData{
		Assets: []models.Asset{{
			Id: "a-sh030-light", MTime: 2, Name: "SH030_light", Extension: ".blend", StatusId: "st-todo", AssetTypeId: "at-light", CollectionId: "col-sc01",
		}},
	}
	require.Error(t, AuthorizeProjectDataWriteWithPolicy(tx, "u-sup-anim", false, supCrossDept, supPol))
}
