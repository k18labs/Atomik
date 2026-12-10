.PHONY: test-etcd-integration test-etcd-bond-integration
.PHONY: release-check

# Cross-build Linux release archives, generate checksums, and verify the local
# outputs. Set VERSION=vX.Y.Z to control archive names; SOURCE_DATE_EPOCH may be
# set to reproduce a specific release timestamp.
release-check:
	go run ./scripts/release build --out dist --version "$(if $(VERSION),$(VERSION),dev)" --source-date-epoch "$(if $(SOURCE_DATE_EPOCH),$(SOURCE_DATE_EPOCH),0)"
	go run ./scripts/release finalize --dir dist
	go run ./scripts/release verify --dir dist

# Starts an ephemeral, TLS-enabled three-member etcd quorum for the opt-in
# integration suite. Test data and fixture keys stay under a temporary
# directory outside the repository and are removed after the run.
test-etcd-integration:
	@set -eu; \
	test_data_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/atomik-etcd-integration.XXXXXX"); \
	export ATOMIK_ETCD_TEST_DATA_DIR="$$test_data_dir"; \
	compose='docker compose --project-name atomik-etcd-integration -f testdata/etcd/docker-compose.yml'; \
	trap "$$compose down --volumes; rm -rf -- '$$test_data_dir'" EXIT; \
	go run ./scripts/etcd-integration-certs --out "$$test_data_dir/certs"; \
	$$compose up -d --wait --wait-timeout 120; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS=1 \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdStoreRealQuorum$$' -count=1 -v; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdIndependentStoreAssignmentFencing$$' -count=1 -v; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	ATOMIK_ETCD_BOND_QUORUM_LOSS=1 \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdBondNetworkBackendConformance$$' -count=1 -v; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	go test -tags=etcdintegration ./internal/agent -run '^TestEtcdBackedAssignmentWorkerMTLS$$' -count=1 -v; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS=1 \
	go test -tags=etcdintegration ./internal/agent -run '^TestEtcdBackedAssignmentWorkerMTLS$$' -count=1 -v; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdSnapshotRestoreRecovery$$' -count=1 -v; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS=1 \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdCriticalOperationsFailClosedWithoutQuorum$$' -count=1 -v

test-etcd-bond-integration:
	@set -eu; \
	test_data_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/atomik-etcd-bond.XXXXXX"); \
	export ATOMIK_ETCD_TEST_DATA_DIR="$$test_data_dir"; \
	compose='docker compose --project-name atomik-etcd-integration -f testdata/etcd/docker-compose.yml'; \
	printf 'ATOMIK_ETCD_TEST_DATA_DIR=%s\n' "$$test_data_dir" > "$$test_data_dir/compose.env"; \
	compose="docker compose --env-file '$$test_data_dir/compose.env' --project-name atomik-etcd-integration -f testdata/etcd/docker-compose.yml"; \
	trap "$$compose down --volumes; rm -rf -- '$$test_data_dir'" EXIT; \
	go run ./scripts/etcd-integration-certs --out "$$test_data_dir/certs"; \
	$$compose up -d --wait --wait-timeout 120; \
	sudo env "PATH=$$PATH" "HOME=$$HOME" "ATOMIK_ETCD_TEST_DATA_DIR=$$test_data_dir" \
	ATOMIK_NETWORK_INTEGRATION=1 ATOMIK_ETCD_BOND_DATAPLANE=1 \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	"$$(command -v go)" test ./internal/network/linux -run '^TestLinuxPrivilegedEtcdBondQuorumRecovery$$' -count=1 -v
