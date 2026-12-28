# Read-only Windows Defender health check. Run in an authorized environment.
$ErrorActionPreference = "Stop"
try {
    $status = Get-MpComputerStatus
    [PSCustomObject]@{
        AntivirusEnabled = $status.AntivirusEnabled
        RealTimeProtectionEnabled = $status.RealTimeProtectionEnabled
        AntispywareEnabled = $status.AntispywareEnabled
        SignatureLastUpdated = $status.AntivirusSignatureLastUpdated
    } | Format-List
} catch {
    Write-Warning "Could not query Defender status: $($_.Exception.Message)"
}
