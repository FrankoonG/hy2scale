//go:build !mesh_devlanes

package app

// meshPermissionMode: release builds cannot enable endpoints that need permission.
const meshPermissionMode = "release"
