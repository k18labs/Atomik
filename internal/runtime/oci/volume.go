package oci

import (
	"errors"
	"path"
	"strings"

	"github.com/k18labs/atomik/internal/domain"
)

const (
	maxVolumeClaims      = 8
	maxVolumeMountPath   = 1024
	maxVolumePathSegment = 255
	maxVolumeRootPath    = 2048
)

type volumeMount struct {
	source string
	target string
}

func validateVolumeClaims(claims []domain.VolumeClaim) error {
	if len(claims) > maxVolumeClaims {
		return errors.New("at most 8 persistent volume claims are allowed")
	}
	seen := make(map[string]struct{}, len(claims))
	targets := make([]string, 0, len(claims))
	for _, claim := range claims {
		if !validObjectName(claim.Name) {
			return errors.New("volume claim names must be lowercase DNS-style labels")
		}
		if _, exists := seen[claim.Name]; exists {
			return errors.New("volume claim names must be unique")
		}
		seen[claim.Name] = struct{}{}
		if !validVolumeMountPath(claim.MountPath) {
			return errors.New("volume mount paths must be clean absolute paths under 1024 bytes, with components under 256 bytes, excluding /, commas, and control characters")
		}
		for _, target := range targets {
			if claim.MountPath == target || strings.HasPrefix(claim.MountPath, target+"/") || strings.HasPrefix(target, claim.MountPath+"/") {
				return errors.New("volume mount paths must not overlap")
			}
		}
		targets = append(targets, claim.MountPath)
	}
	return nil
}

func validVolumeMountPath(value string) bool {
	if !path.IsAbs(value) || path.Clean(value) != value || value == "/" || len(value) > maxVolumeMountPath || strings.ContainsAny(value, ",=\\\x00\r\n") {
		return false
	}
	for _, component := range strings.Split(strings.TrimPrefix(value, "/"), "/") {
		if len(component) > maxVolumePathSegment {
			return false
		}
	}
	return true
}

func validVolumeOwnerID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, c := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
