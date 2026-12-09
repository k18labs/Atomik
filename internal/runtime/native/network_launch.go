package native

import (
	"fmt"
	"time"

	"github.com/k18labs/atomik/internal/network"
)

func networkAssignmentIdentity(owner WorkloadIdentity) network.AssignmentIdentity {
	return network.AssignmentIdentity{AtomID: owner.AtomID, Generation: owner.Generation, Replica: owner.Replica, AssignmentID: owner.AssignmentID, FencingEpoch: owner.FencingEpoch}
}

func validateNetworkLaunch(owner WorkloadIdentity, launch NetworkLaunch) error {
	if !networkLaunchSupported() || launch.Target == nil || !validNetworkCredentials(launch.UID, launch.GID) {
		return fmt.Errorf("native Bond launch requires a Linux provider and dedicated nonzero UID and GID: %w", ErrUnsupportedPolicy)
	}
	return validateNetworkEvidence(owner, launch.Evidence)
}

func validNetworkCredentials(uid, gid uint32) bool {
	// Linux reserves the maximum value for leaving a credential unchanged.
	return uid != 0 && gid != 0 && uid != ^uint32(0) && gid != ^uint32(0)
}

func validateNetworkEvidence(owner WorkloadIdentity, evidence network.Evidence) error {
	if err := evidence.ValidateFor(networkAssignmentIdentity(owner)); err != nil {
		return err
	}
	if evidence.ProviderVersion != network.SupportedBondProviderVersion || evidence.VerifiedAt.After(time.Now().Add(network.ProviderClockSkewTolerance)) {
		return fmt.Errorf("%w: invalid native Bond provider evidence", network.ErrInvalid)
	}
	return nil
}

func validateNetworkRecovery(owner WorkloadIdentity, record *networkRecovery) error {
	if record == nil {
		return nil
	}
	if record.NamespaceDevice == 0 || !validNetworkCredentials(record.UID, record.GID) {
		return fmt.Errorf("%w: invalid native Bond network recovery metadata", network.ErrInvalid)
	}
	return validateNetworkEvidence(owner, record.Evidence)
}
