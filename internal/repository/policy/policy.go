package policy

import "strings"

const (
	DeptArtAndWriting  = "art-and-writing"
	DeptAssets         = "assets"
	DeptAnimation      = "animation"
	DeptLightingAndVfx = "lighting-and-vfx"
	DeptPostProduction = "post-production"
	DeptCommon         = "common"
	DeptShotsShared    = "shots"
)

type UserPolicy struct {
	UserId           string
	Enforced         bool
	AllDepartments   bool
	Departments      map[string]bool
	BrowseDepartment bool
	SoftLockExempt   bool
}

var assetTypeDepartment = map[string]string{
	"concept art":         DeptArtAndWriting,
	"concept_art":         DeptArtAndWriting,
	"storyboard":          DeptArtAndWriting,
	"storyboards":         DeptArtAndWriting,
	"script":              DeptArtAndWriting,
	"3d modelling":        DeptAssets,
	"3d_modelling":        DeptAssets,
	"3d modeling":         DeptAssets,
	"rigging":             DeptAssets,
	"surface texture art": DeptAssets,
	"surface_texture_art": DeptAssets,
	"surfacing":           DeptAssets,
	"textures":            DeptAssets,
	"layout":              DeptAnimation,
	"animation":           DeptAnimation,
	"lighting":            DeptLightingAndVfx,
	"vfx":                 DeptLightingAndVfx,
	"video editing":       DeptPostProduction,
	"video_editing":       DeptPostProduction,
	"editorial":           DeptPostProduction,
	"sound design":        DeptPostProduction,
	"sound_design":        DeptPostProduction,
	"voice acting":        DeptPostProduction,
	"voice_acting":        DeptPostProduction,
	"audio":               DeptPostProduction,
}

func ResolveCollectionDepartment(collectionPath string) string {
	norm := strings.ToLower(strings.TrimSpace(collectionPath))
	if norm == "" {
		return ""
	}
	if !strings.HasPrefix(norm, "/") {
		norm = "/" + norm
	}
	if !strings.HasSuffix(norm, "/") {
		norm += "/"
	}
	switch {
	case strings.HasPrefix(norm, "/common/"):
		return DeptCommon
	case strings.HasPrefix(norm, "/pre-production/"), strings.HasPrefix(norm, "/art and writing/"), strings.HasPrefix(norm, "/art-and-writing/"):
		return DeptArtAndWriting
	case strings.HasPrefix(norm, "/assets/"):
		return DeptAssets
	case strings.HasPrefix(norm, "/post-production/"), strings.HasPrefix(norm, "/post production/"):
		return DeptPostProduction
	case strings.HasPrefix(norm, "/shots/"):
		return DeptShotsShared
	default:
		return ""
	}
}

func ResolveAssetDepartment(assetTypeName, collectionPath string) string {
	key := strings.ToLower(strings.TrimSpace(assetTypeName))
	if dept, ok := assetTypeDepartment[key]; ok {
		return dept
	}
	return ResolveCollectionDepartment(collectionPath)
}

func (p UserPolicy) AllowsDepartment(dept string) bool {
	if !p.Enforced || p.AllDepartments {
		return true
	}
	if dept == "" {
		return false
	}
	return p.Departments[dept]
}

func (p UserPolicy) CanBrowseCollection(collectionPath string, isShared bool) bool {
	if !p.Enforced || p.AllDepartments || isShared {
		return true
	}
	dept := ResolveCollectionDepartment(collectionPath)
	if dept == DeptCommon {
		return true
	}
	if !p.BrowseDepartment {
		return false
	}
	if dept == DeptShotsShared {
		return p.Departments[DeptAnimation] || p.Departments[DeptLightingAndVfx]
	}
	return p.AllowsDepartment(dept)
}

func (p UserPolicy) CanWriteCollection(collectionPath string) bool {
	if !p.Enforced || p.AllDepartments {
		return true
	}
	dept := ResolveCollectionDepartment(collectionPath)
	if dept == DeptShotsShared {
		return p.Departments[DeptAnimation] || p.Departments[DeptLightingAndVfx]
	}
	return p.AllowsDepartment(dept)
}

func (p UserPolicy) CanReadAssetDirect(assigneeId, assetTypeName, collectionPath string, isShared bool) bool {
	if !p.Enforced || p.AllDepartments {
		return true
	}
	if assigneeId != "" && assigneeId == p.UserId {
		return true
	}
	if isShared || ResolveCollectionDepartment(collectionPath) == DeptCommon {
		return true
	}
	if !p.BrowseDepartment {
		return false
	}
	return p.AllowsDepartment(ResolveAssetDepartment(assetTypeName, collectionPath))
}

func (p UserPolicy) CanWriteAsset(assigneeId, assetTypeName, collectionPath string, isNew bool) bool {
	if !p.Enforced || p.AllDepartments {
		return true
	}
	dept := ResolveAssetDepartment(assetTypeName, collectionPath)
	if !p.AllowsDepartment(dept) {
		return false
	}
	// contributors only push edits to their own claimed shot
	if !isNew && !p.SoftLockExempt && assigneeId != p.UserId {
		return false
	}
	return true
}
