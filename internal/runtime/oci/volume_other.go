//go:build !linux

package oci

import "errors"

func validateVolumeRoot(root string) (string, error) {
	if root == "" {
		return "", nil
	}
	return "", errors.New("OCI local persistent volumes require Linux no-follow directory support")
}

func persistentClaimPath(root, ownerID, claimName string) (string, error) {
	return "", errors.New("OCI local persistent volumes require Linux no-follow directory support")
}
