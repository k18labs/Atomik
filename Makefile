.PHONY: test-etcd-integration

# Starts an ephemeral, TLS-enabled three-member etcd quorum for the opt-in
# integration suite. Test data and fixture keys stay under a temporary
# directory outside the repository and are removed after the run.
test-etcd-integration:
	@set -eu; \
	test_data_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/atomik-etcd-integration.XXXXXX"); \
	export ATOMIK_ETCD_TEST_DATA_DIR="$$test_data_dir"; \
	compose='docker compose --project-name atomik-etcd-integration -f testdata/etcd/docker-compose.yml'; \
	trap "$$compose down; rm -rf -- '$$test_data_dir'" EXIT; \
	go run ./scripts/etcd-integration-certs --out "$$test_data_dir/certs"; \
	$$compose up -d --wait --wait-timeout 120; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA="$$test_data_dir/certs/ca.crt" \
	ATOMIK_ETCD_INTEGRATION_CERT="$$test_data_dir/certs/client.crt" \
	ATOMIK_ETCD_INTEGRATION_KEY="$$test_data_dir/certs/client.key" \
	ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS=1 \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdStoreRealQuorum$$' -count=1 -v
