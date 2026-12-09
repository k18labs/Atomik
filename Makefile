.PHONY: test-etcd-integration

# Starts an ephemeral, TLS-enabled three-member etcd quorum for the opt-in
# integration suite. Test data and fixture keys stay under ignored .data/.
test-etcd-integration:
	@set -eu; \
	go run ./scripts/etcd-integration-certs --out testdata/etcd/.data/certs; \
	compose='docker compose --project-name atomik-etcd-integration -f testdata/etcd/docker-compose.yml'; \
	trap "$$compose down" EXIT; \
	$$compose up -d --wait --wait-timeout 120; \
	ATOMIK_ETCD_INTEGRATION_ENDPOINTS='https://localhost:23791,https://localhost:23792,https://localhost:23793' \
	ATOMIK_ETCD_INTEGRATION_CA='$(CURDIR)/testdata/etcd/.data/certs/ca.crt' \
	ATOMIK_ETCD_INTEGRATION_CERT='$(CURDIR)/testdata/etcd/.data/certs/client.crt' \
	ATOMIK_ETCD_INTEGRATION_KEY='$(CURDIR)/testdata/etcd/.data/certs/client.key' \
	go test -tags=etcdintegration ./internal/state -run '^TestEtcdStoreRealQuorum$$' -count=1 -v
