param(
    [Parameter(Mandatory = $true)][ValidateSet("save", "restore")][string]$Action,
    [Parameter(Mandatory = $true)][string]$Snapshot,
    [string]$Etcdctl = "etcdctl",
    [string]$Etcdutl = "etcdutl",
    [string]$Endpoints,
    [string]$CACert,
    [string]$ClientCert,
    [string]$ClientKey,
    [string]$SourceClusterID,
    [string]$NewClusterID,
    [string]$MemberName,
    [string]$InitialCluster,
    [string]$PeerURLs,
    [string]$DataDir,
    [long]$BumpRevision = 1000000000
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-Tool([string]$Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required Etcd tool '$Name' was not found. Install matching etcdctl/etcdutl binaries first."
    }
}

function Get-SnapshotStatus([string]$Path) {
    $statusText = & $Etcdutl snapshot status $Path --write-out=json
    if ($LASTEXITCODE -ne 0) { throw "etcdutl snapshot status rejected the snapshot." }
    try { $status = $statusText | ConvertFrom-Json -ErrorAction Stop } catch { throw "etcdutl returned invalid snapshot status JSON." }
    if (-not $status.hash -or [long]$status.revision -le 0) { throw "Snapshot status is missing a valid hash or positive revision." }
    return $status
}

Assert-Tool $Etcdutl
if ($Action -eq "save") {
    Assert-Tool $Etcdctl
    foreach ($required in @(@("endpoints", $Endpoints), @("CA certificate", $CACert), @("client certificate", $ClientCert), @("client key", $ClientKey))) {
        if ([string]::IsNullOrWhiteSpace($required[1])) { throw "Snapshot save requires $($required[0])." }
    }
    if (Test-Path -LiteralPath $Snapshot) { throw "Snapshot destination already exists: $Snapshot" }
    $parent = Split-Path -Parent ([IO.Path]::GetFullPath($Snapshot))
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw "Snapshot parent directory does not exist: $parent" }
    & $Etcdctl --endpoints $Endpoints --cacert $CACert --cert $ClientCert --key $ClientKey snapshot save $Snapshot
    if ($LASTEXITCODE -ne 0) { throw "etcdctl snapshot save failed." }
    try {
        $status = Get-SnapshotStatus $Snapshot
        $digest = (Get-FileHash -LiteralPath $Snapshot -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Output ("Snapshot validated: revision={0}; etcd-hash={1}; sha256:{2}; bytes={3}" -f $status.revision, $status.hash, $digest, (Get-Item -LiteralPath $Snapshot).Length)
    } catch {
        Remove-Item -LiteralPath $Snapshot -Force -ErrorAction SilentlyContinue
        throw
    }
    return
}

if ([string]::IsNullOrWhiteSpace($SourceClusterID) -or [string]::IsNullOrWhiteSpace($NewClusterID) -or $SourceClusterID -eq $NewClusterID) {
    throw "Restore requires distinct source and new Etcd cluster identities."
}
foreach ($required in @(@("member name", $MemberName), @("initial cluster", $InitialCluster), @("peer URLs", $PeerURLs), @("data directory", $DataDir))) {
    if ([string]::IsNullOrWhiteSpace($required[1])) { throw "Restore requires $($required[0])." }
}
if ($BumpRevision -lt 1000000) { throw "Revision bump must be at least 1,000,000 to invalidate restored watch cursors." }
$status = Get-SnapshotStatus $Snapshot
if (Test-Path -LiteralPath $DataDir) {
    if (-not (Test-Path -LiteralPath $DataDir -PathType Container) -or (Get-ChildItem -LiteralPath $DataDir -Force | Select-Object -First 1)) {
        throw "Restore data directory must be absent or empty: $DataDir"
    }
}
$restoreArgs = @(
    "snapshot", "restore", $Snapshot,
    "--name", $MemberName,
    "--data-dir", $DataDir,
    "--initial-cluster", $InitialCluster,
    "--initial-cluster-token", $NewClusterID,
    "--initial-advertise-peer-urls", $PeerURLs,
    "--bump-revision", $BumpRevision.ToString(),
    "--mark-compacted"
)
& $Etcdutl @restoreArgs
if ($LASTEXITCODE -ne 0) { throw "etcdutl snapshot restore failed; do not start Atomik." }
Write-Output ("Restore prepared from revision {0} with bump {1} for new cluster identity '{2}'. Start the new Etcd cluster, install the Atomik recovery fence, and keep Atomik stopped." -f $status.revision, $BumpRevision, $NewClusterID)
