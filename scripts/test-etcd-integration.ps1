$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$composeArgs = @(
    "compose",
    "--project-name", "atomik-etcd-integration",
    "-f", "testdata/etcd/docker-compose.yml"
)
$fixtureDir = Join-Path $repoRoot "testdata/etcd/.data/certs"
$testExitCode = 1
$previousEnvironment = @{
    Endpoints = $env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS
    CA = $env:ATOMIK_ETCD_INTEGRATION_CA
    Cert = $env:ATOMIK_ETCD_INTEGRATION_CERT
    Key = $env:ATOMIK_ETCD_INTEGRATION_KEY
}

Push-Location $repoRoot
try {
    & go run ./scripts/etcd-integration-certs --out "testdata/etcd/.data/certs"
    if ($LASTEXITCODE -ne 0) { throw "etcd test certificate generation failed" }

    & docker @composeArgs up -d --wait --wait-timeout 120
    if ($LASTEXITCODE -ne 0) { throw "three-member etcd fixture did not become healthy" }

    $env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS = "https://localhost:23791,https://localhost:23792,https://localhost:23793"
    $env:ATOMIK_ETCD_INTEGRATION_CA = "$fixtureDir/ca.crt"
    $env:ATOMIK_ETCD_INTEGRATION_CERT = "$fixtureDir/client.crt"
    $env:ATOMIK_ETCD_INTEGRATION_KEY = "$fixtureDir/client.key"

    & go test -tags=etcdintegration ./internal/state -run '^TestEtcdStoreRealQuorum$' -count=1 -v
    $testExitCode = $LASTEXITCODE
    if ($testExitCode -ne 0) { throw "etcd integration suite failed with exit code $testExitCode" }
}
finally {
    if ($null -eq $previousEnvironment.Endpoints) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_ENDPOINTS = $previousEnvironment.Endpoints }
    if ($null -eq $previousEnvironment.CA) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_CA -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_CA = $previousEnvironment.CA }
    if ($null -eq $previousEnvironment.Cert) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_CERT -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_CERT = $previousEnvironment.Cert }
    if ($null -eq $previousEnvironment.Key) { Remove-Item Env:ATOMIK_ETCD_INTEGRATION_KEY -ErrorAction SilentlyContinue } else { $env:ATOMIK_ETCD_INTEGRATION_KEY = $previousEnvironment.Key }
    & docker @composeArgs down
    Pop-Location
}
