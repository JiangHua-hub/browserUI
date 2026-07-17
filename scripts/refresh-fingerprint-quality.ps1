param(
    [string]$LibraryDir = "",
    [int]$DisplayThreshold = 80
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..")
if ([string]::IsNullOrWhiteSpace($LibraryDir)) {
    $LibraryDir = Join-Path $RepoRoot "fingerprints\backup_library"
}

$IndexPath = Join-Path $LibraryDir "index.json"
if (-not (Test-Path -LiteralPath $IndexPath)) {
    throw "index.json not found: $IndexPath"
}

function Add-Issue {
    param(
        [System.Collections.Generic.List[object]]$Issues,
        [string]$Code,
        [string]$Severity,
        [string]$Message,
        [int]$Penalty
    )
    $Issues.Add([pscustomobject]@{
        code = $Code
        severity = $Severity
        message = $Message
        penalty = $Penalty
    })
}

function Get-Prop {
    param($Object, [string[]]$Path, $Default = $null)
    $value = $Object
    foreach ($part in $Path) {
        if ($null -eq $value) { return $Default }
        $prop = $value.PSObject.Properties[$part]
        if ($null -eq $prop) { return $Default }
        $value = $prop.Value
    }
    if ($null -eq $value) { return $Default }
    return $value
}

function Get-ChromeMajorFromText {
    param([string]$Text)
    if ($Text -match 'Chrome[_/](\d+)') { return [int]$Matches[1] }
    return 0
}

function Get-MajorFromVersion {
    param([string]$Version)
    if ($Version -match '^(\d+)') { return [int]$Matches[1] }
    return 0
}

function Get-PlatformFromUa {
    param([string]$Ua)
    if ($Ua -match 'Android') { return 'Android' }
    if ($Ua -match 'Windows NT') { return 'Windows' }
    if ($Ua -match 'Macintosh|Mac OS X') { return 'macOS' }
    if ($Ua -match 'Linux|X11') { return 'Linux' }
    return ''
}

function Test-ReservedIp {
    param([string]$Ip)
    if ($Ip -notmatch '^(\d+)\.(\d+)\.(\d+)\.(\d+)$') { return $false }
    $a = [int]$Matches[1]; $b = [int]$Matches[2]; $c = [int]$Matches[3]
    return (
        $a -eq 10 -or $a -eq 127 -or $a -eq 0 -or
        ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or
        ($a -eq 192 -and $b -eq 168) -or
        ($a -eq 169 -and $b -eq 254) -or
        ($a -eq 192 -and $b -eq 0 -and $c -eq 2) -or
        ($a -eq 198 -and $b -eq 51 -and $c -eq 100) -or
        ($a -eq 203 -and $b -eq 0 -and $c -eq 113)
    )
}

function New-CoreSignature {
    param($Fingerprint, $Profile)
    $parts = @(
        ($Profile.platform + '').ToLowerInvariant(),
        (Get-ChromeMajorFromText ($Profile.userAgent + '')),
        ((Get-Prop $Fingerprint @('webgl','vendor') '') + '').ToLowerInvariant(),
        ((Get-Prop $Fingerprint @('webgl','renderer') '') + '').ToLowerInvariant(),
        (Get-Prop $Fingerprint @('hardware','concurrency') 0),
        (Get-Prop $Fingerprint @('hardware','memory') 0),
        (Get-Prop $Fingerprint @('screen','width') 0),
        (Get-Prop $Fingerprint @('screen','height') 0),
        (Get-Prop $Fingerprint @('screen','colorDepth') 0),
        (Get-Prop $Fingerprint @('webaudio') 0),
        (Get-Prop $Fingerprint @('clientrect','x') 0),
        (Get-Prop $Fingerprint @('clientrect','y') 0),
        (Get-Prop $Fingerprint @('canvas','noise') 0)
    ) -join '|'
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($parts))).Replace('-','').ToLowerInvariant())
    } finally {
        $sha.Dispose()
    }
}

function Get-QualityStatus {
    param([int]$Score, [object[]]$Issues)
    $hasCritical = @($Issues | Where-Object { $_.severity -eq 'critical' }).Count -gt 0
    $hasHigh = @($Issues | Where-Object { $_.severity -eq 'high' }).Count -gt 0
    if ($Score -lt 60 -or $hasCritical) { return 'quarantined' }
    if ($Score -ge 90 -and -not $hasHigh) { return 'verified' }
    return 'warning'
}

function Test-FingerprintQuality {
    param($Fingerprint, $Profile)

    $issues = [System.Collections.Generic.List[object]]::new()
    $required = @(
        @('canvas','noise'), @('webrtc','enable'), @('webrtc','public'), @('webrtc','private'),
        @('position','longitude'), @('position','latitude'),
        @('webgl','vendor'), @('webgl','renderer'),
        @('gpu','device'), @('gpu','description'),
        @('webaudio'), @('clientrect','x'), @('clientrect','y'),
        @('screen','width'), @('screen','height'), @('screen','colorDepth'), @('screen','availWidth'), @('screen','availHeight'),
        @('mobile','touchsupport'), @('hardware','concurrency'), @('hardware','memory'),
        @('clientHint','platform'), @('clientHint','navigator.platform'), @('clientHint','ua_full_version'), @('clientHint','mobile'), @('clientHint','architecture'), @('clientHint','bitness'),
        @('languages','js'), @('languages','http'),
        @('software','cookie'), @('software','java'), @('software','dnt'),
        @('tls','enable_mitm'), @('tls','mitm_listen_port'), @('tls','utls_profile'), @('tls','upstream_proxy'), @('tls','http2_fingerprint')
    )
    foreach ($path in $required) {
        if ($null -eq (Get-Prop $Fingerprint $path $null)) {
            Add-Issue $issues 'SCHEMA_MISSING_FIELD' 'critical' ("Missing required field: " + ($path -join '.')) 35
        }
    }

    $ua = $Profile.userAgent + ''
    $platform = if ($Profile.platform) { $Profile.platform + '' } else { Get-Prop $Fingerprint @('clientHint','platform') '' }
    $uaPlatform = Get-PlatformFromUa $ua
    $clientPlatform = Get-Prop $Fingerprint @('clientHint','platform') ''
    $navPlatform = Get-Prop $Fingerprint @('clientHint','navigator.platform') ''
    $mobile = Get-Prop $Fingerprint @('clientHint','mobile') ''
    $renderer = Get-Prop $Fingerprint @('webgl','renderer') ''
    $uaMajor = Get-ChromeMajorFromText $ua
    $chMajor = Get-MajorFromVersion (Get-Prop $Fingerprint @('clientHint','ua_full_version') '')
    $tlsMajor = Get-ChromeMajorFromText (Get-Prop $Fingerprint @('tls','utls_profile') ($Profile.utlsProfile + ''))

    if ($uaPlatform -and $platform -and $uaPlatform -ne $platform) {
        Add-Issue $issues 'UA_PLATFORM_MISMATCH' 'critical' "UA platform $uaPlatform conflicts with platform $platform" 35
    }
    if ($clientPlatform -and $platform -and $clientPlatform -ne $platform) {
        Add-Issue $issues 'CLIENT_HINT_PLATFORM_MISMATCH' 'critical' "Client Hint platform $clientPlatform conflicts with platform $platform" 35
    }
    if ($uaMajor -and $chMajor -and $uaMajor -ne $chMajor) {
        Add-Issue $issues 'UA_CLIENT_HINT_VERSION_MISMATCH' 'critical' "UA Chrome $uaMajor conflicts with Client Hint Chrome $chMajor" 35
    }
    if ($uaMajor -and $tlsMajor -and $uaMajor -ne $tlsMajor) {
        Add-Issue $issues 'UA_TLS_VERSION_MISMATCH' 'critical' "UA Chrome $uaMajor conflicts with TLS Chrome $tlsMajor" 35
    }

    if ($platform -eq 'Windows' -and $navPlatform -notmatch '^Win') {
        Add-Issue $issues 'NAVIGATOR_PLATFORM_MISMATCH' 'medium' 'Windows should use Win32/Win64 navigator.platform' 10
    } elseif ($platform -eq 'macOS' -and $navPlatform -ne 'MacIntel') {
        Add-Issue $issues 'NAVIGATOR_PLATFORM_MISMATCH' 'medium' 'macOS Chrome normally reports MacIntel' 10
    } elseif (($platform -eq 'Linux' -or $platform -eq 'Android') -and $navPlatform -notmatch 'Linux') {
        Add-Issue $issues 'NAVIGATOR_PLATFORM_MISMATCH' 'medium' "$platform should report Linux-based navigator.platform" 10
    }

    $width = [double](Get-Prop $Fingerprint @('screen','width') 0)
    $height = [double](Get-Prop $Fingerprint @('screen','height') 0)
    $touch = [double](Get-Prop $Fingerprint @('mobile','touchsupport') 0)
    $isMobile = $platform -eq 'Android' -or $Profile.deviceClass -eq 'mobile'
    if ($isMobile) {
        if ($mobile -ne '?1') { Add-Issue $issues 'MOBILE_FLAG_MISMATCH' 'critical' 'Mobile profile should use clientHint.mobile ?1' 35 }
        if ($touch -lt 1) { Add-Issue $issues 'TOUCH_SUPPORT_MISMATCH' 'critical' 'Mobile profile should expose touch support' 35 }
        if ($width -gt 900 -or $height -lt 500) { Add-Issue $issues 'MOBILE_SCREEN_UNUSUAL' 'medium' 'Mobile screen dimensions are unusual' 10 }
    } else {
        if ($mobile -eq '?1') { Add-Issue $issues 'MOBILE_FLAG_MISMATCH' 'critical' 'Desktop profile should use clientHint.mobile ?0' 35 }
        if ($width -gt 0 -and $width -lt 800) { Add-Issue $issues 'DESKTOP_SCREEN_UNUSUAL' 'medium' 'Desktop screen width is unusually small' 10 }
        if ($touch -gt 5) { Add-Issue $issues 'DESKTOP_TOUCH_UNUSUAL' 'low' 'Desktop touch support is unusually high' 4 }
    }

    if ($platform -eq 'Windows' -and $renderer -notmatch 'Direct3D|D3D|SwiftShader') {
        Add-Issue $issues 'WEBGL_PLATFORM_MISMATCH' 'medium' 'Windows WebGL should usually be ANGLE/Direct3D' 10
    } elseif (($platform -eq 'macOS' -or $platform -eq 'Linux' -or $platform -eq 'Android') -and $renderer -match 'Direct3D') {
        Add-Issue $issues 'WEBGL_PLATFORM_MISMATCH' 'critical' "$platform WebGL should not expose Direct3D" 35
    }
    if ($platform -eq 'Android' -and $renderer -notmatch 'Adreno|Mali|PowerVR|OpenGL ES') {
        Add-Issue $issues 'WEBGL_ANDROID_RENDERER_UNUSUAL' 'medium' 'Android renderer is not a common mobile GPU renderer' 10
    }

    $concurrency = [double](Get-Prop $Fingerprint @('hardware','concurrency') 0)
    $memory = [double](Get-Prop $Fingerprint @('hardware','memory') 0)
    if ($concurrency -lt 1 -or $concurrency -gt 64) { Add-Issue $issues 'HARDWARE_CONCURRENCY_RANGE' 'medium' 'hardware.concurrency is outside common range' 10 }
    if ($memory -lt 1 -or $memory -gt 64) { Add-Issue $issues 'HARDWARE_MEMORY_RANGE' 'medium' 'hardware.memory is outside common range' 10 }

    if (Test-ReservedIp (Get-Prop $Fingerprint @('webrtc','public') '')) {
        Add-Issue $issues 'WEBRTC_PUBLIC_RESERVED_IP' 'high' 'webrtc.public is private or documentation-reserved; align before launch' 20
    }

    $jsLang = (Get-Prop $Fingerprint @('languages','js') '').Split(',')[0].Trim()
    $httpLang = (Get-Prop $Fingerprint @('languages','http') '').Split(',')[0].Trim()
    if ($jsLang -and $httpLang -and $jsLang -ne $httpLang) {
        Add-Issue $issues 'LANGUAGE_HEADER_MISMATCH' 'medium' 'languages.js primary differs from languages.http' 10
    }

    $score = 100
    foreach ($issue in $issues) { $score -= $issue.penalty }
    if ($score -lt 0) { $score = 0 }
    if ($score -gt 100) { $score = 100 }

    $publicIssues = @($issues | ForEach-Object {
        [pscustomobject]@{ code = $_.code; severity = $_.severity; message = $_.message }
    })
    return [pscustomobject]@{
        status = Get-QualityStatus $score $publicIssues
        score = $score
        issues = $publicIssues
        coreSignature = New-CoreSignature $Fingerprint $Profile
    }
}

$index = Get-Content -Raw -LiteralPath $IndexPath | ConvertFrom-Json
$signatureMap = @{}
$qualityById = @{}

foreach ($profile in $index.profiles) {
    $relative = ($profile.file + '') -replace '/', '\'
    $filePath = Join-Path $LibraryDir $relative
    if (-not (Test-Path -LiteralPath $filePath)) {
        $quality = [pscustomobject]@{
            status = 'quarantined'
            score = 0
            issues = @([pscustomobject]@{ code='FILE_MISSING'; severity='critical'; message="Fingerprint file is missing: $relative" })
            coreSignature = ''
        }
    } else {
        try {
            $fingerprint = Get-Content -Raw -LiteralPath $filePath | ConvertFrom-Json
            $quality = Test-FingerprintQuality $fingerprint $profile
        } catch {
            $quality = [pscustomobject]@{
                status = 'quarantined'
                score = 0
                issues = @([pscustomobject]@{ code='JSON_PARSE_FAILED'; severity='critical'; message=$_.Exception.Message })
                coreSignature = ''
            }
        }
    }

    $qualityById[$profile.id] = $quality
    if ($quality.coreSignature) {
        if (-not $signatureMap.ContainsKey($quality.coreSignature)) {
            $signatureMap[$quality.coreSignature] = [System.Collections.Generic.List[string]]::new()
        }
        $signatureMap[$quality.coreSignature].Add($profile.id)
    }
}

foreach ($profile in $index.profiles) {
    $quality = $qualityById[$profile.id]
    if ($quality.coreSignature -and $signatureMap[$quality.coreSignature].Count -gt 1) {
        $issues = [System.Collections.Generic.List[object]]::new()
        foreach ($issue in @($quality.issues)) { $issues.Add($issue) }
        $issues.Add([pscustomobject]@{
            code = 'CORE_SIGNATURE_DUPLICATE'
            severity = 'medium'
            message = 'canvas/audio/clientrect/hardware/screen core signature is duplicated'
        })
        $score = [Math]::Max(0, [int]$quality.score - 15)
        $quality = [pscustomobject]@{
            status = Get-QualityStatus $score @($issues)
            score = $score
            issues = @($issues)
            coreSignature = $quality.coreSignature
        }
    }

    if ($null -eq $profile.PSObject.Properties['quality']) {
        $profile | Add-Member -MemberType NoteProperty -Name quality -Value $quality
    } else {
        $profile.quality = $quality
    }
}

$verified = @($index.profiles | Where-Object { $_.quality.status -eq 'verified' }).Count
$displayable = @($index.profiles | Where-Object { $_.quality.status -eq 'verified' -or $_.quality.score -ge $DisplayThreshold }).Count
$quarantined = @($index.profiles | Where-Object { $_.quality.status -eq 'quarantined' }).Count

if ($null -eq $index.PSObject.Properties['qualitySummary']) {
    $index | Add-Member -MemberType NoteProperty -Name qualitySummary -Value ([pscustomobject]@{})
}
$index.qualitySummary = [pscustomobject]@{
    verified = $verified
    displayable = $displayable
    quarantined = $quarantined
    displayThreshold = $DisplayThreshold
    refreshedAt = (Get-Date).ToString('s')
}

$index | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $IndexPath -Encoding UTF8
Write-Host "Updated $IndexPath"
Write-Host "verified=$verified displayable=$displayable quarantined=$quarantined"
