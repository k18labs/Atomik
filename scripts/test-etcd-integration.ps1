$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$composeArgs = @(
    "compose",
    "--project-name", "atomik-etcd-integration",
    "-f", "testdata/etcd/docker-compose.yml"
)
$dataDir = Join-Path ([IO.Path]::GetTempPath()) ("atomik-etcd-integration-" + [guid]::NewGuid().ToString("N"))
$fixtureDir = Join-Path $dataDir "certs"
$testExitCode = 1
$previousEnvironment = @{
    Endpoints = $env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS
    CA = $env:ATOMIK_ETCD_INTEGRATION_CA
    Cert = $env:ATOMIK_ETCD_INTEGRATION_CERT
    Key = $env:ATOMIK_ETCD_INTEGRATION_KEY
    QuorumLoss = $env:ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS
    BondQuorumLoss = $env:ATOMIK_ETCD_BOND_QUORUM_LOSS
    DataDir = $env:ATOMIK_ETCD_TEST_DATA_DIR
}

Push-Location $repoRoot
try {
    New-Item -ItemType Directory -Path $dataDir | Out-Null
    $env:ATOMIK_ETCD_TEST_DATA_DIR = $dataDir.Replace('\', '/')
    & go run ./scripts/etcd-integration-certs --out $fixtureDir
    if ($LASTEXITCODE -ne 0) { throw "etcd test certificate generation failed" }

    & docker @composeArgs up -d --wait --wait-timeout 120
    if ($LASTEXITCODE -ne 0) { throw "three-member etcd fixture did not become healthy" }

    $env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS = "https://localhost:23791,https://localhost:23792,https://localhost:23793"
    $env:ATOMIK_ETCD_INTEGRATION_CA = "$fixtureDir/ca.crt"
    $env:ATOMIK_ETCD_INTEGRATION_CERT = "$fixtureDir/client.crt"
    $env:ATOMIK_ETCD_INTEGRATION_KEY = "$fixtureDir/client.key"
    $env:ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS = "1"

    & go test -tags=etcdintegration ./internal/state -run '^TestEtcdStoreRealQuorum$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "etcd integration suite failed with exit code $testExitCode" }

    & go test -tags=etcdintegration ./internal/state -run '^TestEtcdIndependentStoreAssignmentFencing$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "independent Etcd store assignment fencing test failed with exit code $testExitCode" }

    $env:ATOMIK_ETCD_BOND_QUORUM_LOSS = "1"
    & go test -tags=etcdintegration ./internal/state -run '^TestEtcdBondNetworkBackendConformance$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "Etcd Bond network-view quorum-loss test failed with exit code $testExitCode" }
    Remove-Item Env:ATOMIK_ETCD_BOND_QUORUM_LOSS -ErrorAction SilentlyContinue

    Remove-Item Env:ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS -ErrorAction SilentlyContinue
    & go test -tags=etcdintegration ./internal/agent -run '^TestEtcdBackedAssignmentWorkerMTLS$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "Etcd-backed agent lost-response integration test failed with exit code $testExitCode" }

    $env:ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS = "1"
    & go test -tags=etcdintegration ./internal/agent -run '^TestEtcdBackedAssignmentWorkerMTLS$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "Etcd-backed agent quorum-loss integration test failed with exit code $testExitCode" }

    & go test -tags=etcdintegration ./internal/state -run '^TestEtcdSnapshotRestoreRecovery$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "etcd snapshot recovery test failed with exit code $testExitCode" }

    & go test -tags=etcdintegration ./internal/state -run '^TestEtcdCriticalOperationsFailClosedWithoutQuorum$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "etcd quorum-loss operations test failed with exit code $testExitCode" }
}
finally {
    if ($null -eq $previousEnvironment.Endpoints) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS = $previousEnvironment.Endpoints }
    if ($null -eq $previousEnvironment.CA) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_CA -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_CA = $previousEnvironment.CA }
    if ($null -eq $previousEnvironment.Cert) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_CERT -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_CERT = $previousEnvironment.Cert }
    if ($null -eq $previousEnvironment.Key) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_KEY -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_KEY = $previousEnvironment.Key }
    if ($null -eq $previousEnvironment.QuorumLoss) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_QUORUM_LOSS = $previousEnvironment.QuorumLoss }
    if ($null -eq $previousEnvironment.BondQuorumLoss) { Remove-Item Env:ATOMIK_ETCD_BOND_QUORUM_LOSS -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_BOND_QUORUM_LOSS = $previousEnvironment.BondQuorumLoss }
    & docker @composeArgs down --volumes
    if ($null -eq $previousEnvironment.DataDir) { Remove-Item Env:ATOMIK_ETCD_TEST_DATA_DIR -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_TEST_DATA_DIR = $previousEnvironment.DataDir }
    $resolvedTempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $resolvedDataDir = [IO.Path]::GetFullPath($dataDir)
    if ($resolvedDataDir.StartsWith($resolvedTempRoot, [StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($resolvedDataDir).StartsWith("atomik-etcd-integration-")) {
        Remove-Item -LiteralPath $resolvedDataDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}
