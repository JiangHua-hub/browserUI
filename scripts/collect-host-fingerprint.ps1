param(
    [string]$TemplatePath = "",
    [string]$OutputPath = "",
    [string]$ChromePath = "",
    [int]$Port = 17891,
    [switch]$FetchPublicIp,
    [switch]$AskGeolocation,
    [switch]$KeepBrowserOpen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..")

if ([string]::IsNullOrWhiteSpace($TemplatePath)) {
    $projectTemplate = Join-Path $RepoRoot "RuyiBrowserUI-Installer\configs\userFingerprint.json"
    $externalTemplate = "D:\Go\test\configs\userFingerprint.json"
    if (Test-Path -LiteralPath $externalTemplate) {
        $TemplatePath = $externalTemplate
    } else {
        $TemplatePath = $projectTemplate
    }
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $RepoRoot "fingerprints\local-host.json"
}

if ([string]::IsNullOrWhiteSpace($ChromePath)) {
    $bundledChrome = Join-Path $RepoRoot "RuyiBrowserUI-Installer\chrome\Chrome-bin\chrome.exe"
    if (Test-Path -LiteralPath $bundledChrome) {
        $ChromePath = $bundledChrome
    } else {
        $ChromePath = "chrome.exe"
    }
}

function Set-JsonProperty {
    param(
        [Parameter(Mandatory = $true)] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name,
        [AllowNull()] $Value
    )

    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        $Object | Add-Member -MemberType NoteProperty -Name $Name -Value $Value
    } else {
        $Object.$Name = $Value
    }
}

function Ensure-JsonObject {
    param(
        [Parameter(Mandatory = $true)] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value) {
        Set-JsonProperty -Object $Object -Name $Name -Value ([pscustomobject]@{})
    }
    return $Object.$Name
}

function Get-FirstValue {
    param([object[]]$Values)
    foreach ($value in $Values) {
        if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
            return $value
        }
    }
    return $null
}

function Get-JsonPropertyValue {
    param(
        [AllowNull()] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    if ($null -eq $Object) {
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        return $null
    }
    return $prop.Value
}

function Convert-AcceptLanguage {
    param([string[]]$Languages)
    if ($null -eq $Languages -or $Languages.Count -eq 0) {
        return $null
    }

    $parts = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $Languages.Count; $i++) {
        $lang = $Languages[$i]
        if ([string]::IsNullOrWhiteSpace($lang)) {
            continue
        }
        if ($i -eq 0) {
            $parts.Add($lang)
        } else {
            $q = [Math]::Max(0.1, 1.0 - ($i * 0.1))
            $parts.Add(("{0};q={1:0.0}" -f $lang, $q))
        }
    }
    return ($parts -join ",")
}

function Get-PrivateIpv4 {
    try {
        $addresses = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object {
                $_.IPAddress -notlike "127.*" -and
                $_.IPAddress -notlike "169.254.*" -and
                $_.PrefixOrigin -ne "WellKnown"
            } |
            Sort-Object -Property InterfaceMetric, PrefixLength

        return Get-FirstValue -Values @($addresses | Select-Object -ExpandProperty IPAddress)
    } catch {
        try {
            $addresses = Get-CimInstance Win32_NetworkAdapterConfiguration |
                Where-Object { $_.IPEnabled -eq $true } |
                ForEach-Object { $_.IPAddress } |
                Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" -and $_ -notlike "127.*" -and $_ -notlike "169.254.*" }

            return Get-FirstValue -Values @($addresses)
        } catch {
            return $null
        }
    }
}

function Get-PublicIp {
    if (-not $FetchPublicIp) {
        return $null
    }
    $endpoints = @(
        "https://api.ipify.org",
        "https://ifconfig.me/ip"
    )
    foreach ($endpoint in $endpoints) {
        try {
            $ip = (Invoke-RestMethod -Uri $endpoint -TimeoutSec 8).ToString().Trim()
            if ($ip -match "^\d+\.\d+\.\d+\.\d+$") {
                return $ip
            }
        } catch {
        }
    }
    return $null
}

function Get-InstalledChromeVersion {
    param([string]$PreferredChromePath)

    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($PreferredChromePath) -and (Test-Path -LiteralPath $PreferredChromePath)) {
        $candidates.Add($PreferredChromePath)
    }
    $possible = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    foreach ($path in $possible) {
        if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path)) {
            $candidates.Add($path)
        }
    }

    foreach ($path in $candidates) {
        try {
            $item = Get-Item -LiteralPath $path
            if ($item.VersionInfo.ProductVersion) {
                return $item.VersionInfo.ProductVersion
            }
        } catch {
        }
    }
    return $null
}

function New-ProbePage {
    param([bool]$UseGeolocation)

    $geoLiteral = if ($UseGeolocation) { "true" } else { "false" }
    return @"
<!doctype html>
<meta charset="utf-8">
<title>Ruyi fingerprint collector</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:32px;line-height:1.5;color:#222}
pre{white-space:pre-wrap;background:#f5f5f5;padding:12px;border-radius:6px}
</style>
<h1>Ruyi fingerprint collector</h1>
<p>This page collects browser-visible properties from this local browser and sends them to the local PowerShell script.</p>
<pre id="status">collecting...</pre>
<script>
(async () => {
  const status = document.getElementById('status');
  const askGeolocation = $geoLiteral;

  function webglInfo() {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return {};
    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
    return {
      vendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
      renderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)
    };
  }

  function rectProbe() {
    const div = document.createElement('div');
    div.style.cssText = 'position:absolute;left:12.25px;top:18.75px;width:123.45px;height:67.89px;transform:scale(1.01);visibility:hidden;';
    document.body.appendChild(div);
    const rect = div.getBoundingClientRect();
    div.remove();
    return { x: Number(rect.x.toFixed(3)), y: Number(rect.y.toFixed(3)) };
  }

  async function audioProbe() {
    try {
      const Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!Ctx) return null;
      const ctx = new Ctx(1, 5000, 44100);
      const osc = ctx.createOscillator();
      const comp = ctx.createDynamicsCompressor();
      osc.type = 'triangle';
      osc.frequency.value = 10000;
      comp.threshold.value = -50;
      comp.knee.value = 40;
      comp.ratio.value = 12;
      comp.attack.value = 0;
      comp.release.value = 0.25;
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      const buffer = await ctx.startRendering();
      const data = buffer.getChannelData(0);
      let sum = 0;
      for (let i = 0; i < data.length; i += 64) sum += Math.abs(data[i]);
      return Number(sum.toFixed(6));
    } catch (e) {
      return null;
    }
  }

  async function clientHints() {
    const uaData = navigator.userAgentData;
    if (!uaData) return {};
    const result = {
      mobile: uaData.mobile ? '?1' : '?0',
      platform: uaData.platform || ''
    };
    if (uaData.getHighEntropyValues) {
      try {
        Object.assign(result, await uaData.getHighEntropyValues([
          'architecture',
          'bitness',
          'platformVersion',
          'uaFullVersion',
          'fullVersionList'
        ]));
      } catch (e) {}
    }
    return result;
  }

  function detectFonts() {
    const candidates = [
      'Arial','Calibri','Cambria','Consolas','Courier New','Georgia',
      'Microsoft YaHei','Microsoft JhengHei','Segoe UI','SimHei','SimSun',
      'Tahoma','Times New Roman','Verdana'
    ];
    const base = ['monospace','sans-serif','serif'];
    const text = 'mmmmmmmmmmlliijjWW@@0123456789';
    const size = '72px';
    const span = document.createElement('span');
    span.style.cssText = 'position:absolute;left:-9999px;top:-9999px;font-size:' + size + ';';
    span.textContent = text;
    document.body.appendChild(span);
    const baseline = {};
    for (const family of base) {
      span.style.fontFamily = family;
      baseline[family] = span.offsetWidth + ':' + span.offsetHeight;
    }
    const found = [];
    for (const font of candidates) {
      let exists = false;
      for (const family of base) {
        span.style.fontFamily = '"' + font + '",' + family;
        const metric = span.offsetWidth + ':' + span.offsetHeight;
        if (metric !== baseline[family]) exists = true;
      }
      if (exists) found.push(font);
    }
    span.remove();
    return found;
  }

  async function geoProbe() {
    if (!askGeolocation || !navigator.geolocation) return null;
    return await new Promise(resolve => {
      navigator.geolocation.getCurrentPosition(
        pos => resolve({
          longitude: pos.coords.longitude,
          latitude: pos.coords.latitude,
          altitude: pos.coords.altitude,
          accuracy: pos.coords.accuracy
        }),
        () => resolve(null),
        { enableHighAccuracy: false, timeout: 15000, maximumAge: 300000 }
      );
    });
  }

  const hints = await clientHints();
  const geo = await geoProbe();
  const payload = {
    userAgent: navigator.userAgent,
    platform: navigator.platform,
    languages: navigator.languages || [navigator.language].filter(Boolean),
    language: navigator.language || '',
    cookieEnabled: navigator.cookieEnabled,
    javaEnabled: typeof navigator.javaEnabled === 'function' ? navigator.javaEnabled() : false,
    doNotTrack: navigator.doNotTrack || window.doNotTrack || navigator.msDoNotTrack || '',
    hardwareConcurrency: navigator.hardwareConcurrency || null,
    deviceMemory: navigator.deviceMemory || null,
    maxTouchPoints: navigator.maxTouchPoints || 0,
    screen: {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      colorDepth: screen.colorDepth,
      pixelDepth: screen.pixelDepth,
      devicePixelRatio: window.devicePixelRatio || 1
    },
    webgl: webglInfo(),
    clientrect: rectProbe(),
    webaudio: await audioProbe(),
    clientHints: hints,
    detectedFonts: detectFonts(),
    geolocation: geo
  };

  const response = await fetch('/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const text = await response.text();
  status.textContent = text;
})().catch(err => {
  document.getElementById('status').textContent = 'failed: ' + (err && err.stack ? err.stack : err);
});
</script>
"@
}

function Read-HttpBody {
    param([System.Net.HttpListenerRequest]$Request)
    $reader = New-Object System.IO.StreamReader($Request.InputStream, $Request.ContentEncoding)
    try {
        return $reader.ReadToEnd()
    } finally {
        $reader.Dispose()
    }
}

function Write-HttpResponse {
    param(
        [System.Net.HttpListenerResponse]$Response,
        [int]$StatusCode,
        [string]$Text,
        [string]$ContentType = "text/plain; charset=utf-8"
    )
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $Response.StatusCode = $StatusCode
    $Response.ContentType = $ContentType
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Response.Close()
}

if (-not (Test-Path -LiteralPath $TemplatePath)) {
    throw "Template file not found: $TemplatePath"
}

$templateJson = Get-Content -Raw -LiteralPath $TemplatePath | ConvertFrom-Json
$notes = New-Object System.Collections.Generic.List[string]

$os = $null
$computer = $null
$cpu = $null
$gpu = $null
try { $os = Get-CimInstance Win32_OperatingSystem } catch { $notes.Add("Could not read Win32_OperatingSystem: $($_.Exception.Message)") }
try { $computer = Get-CimInstance Win32_ComputerSystem } catch { $notes.Add("Could not read Win32_ComputerSystem: $($_.Exception.Message)") }
try { $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 } catch { $notes.Add("Could not read Win32_Processor: $($_.Exception.Message)") }
try { $gpu = Get-CimInstance Win32_VideoController | Where-Object { $_.Name } | Sort-Object -Property AdapterRAM -Descending | Select-Object -First 1 } catch { $notes.Add("Could not read Win32_VideoController: $($_.Exception.Message)") }

$privateIp = Get-PrivateIpv4
$publicIp = Get-PublicIp
$chromeVersion = Get-InstalledChromeVersion -PreferredChromePath $ChromePath

$listener = New-Object System.Net.HttpListener
$prefix = "http://127.0.0.1:$Port/"
$listener.Prefixes.Add($prefix)

try {
    $listener.Start()
} catch {
    throw "Could not start local collector at $prefix. Try another -Port. $($_.Exception.Message)"
}

$probePage = New-ProbePage -UseGeolocation ([bool]$AskGeolocation)
$browserProcess = $null

try {
    $args = @(
        "--new-window",
        "--disable-background-networking",
        "--disable-sync",
        "--no-first-run",
        "--no-default-browser-check",
        $prefix
    )
    $browserProcess = Start-Process -FilePath $ChromePath -ArgumentList $args -PassThru -WindowStyle Normal

    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    $browserPayload = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        $contextTask = $listener.GetContextAsync()
        while (-not $contextTask.AsyncWaitHandle.WaitOne(200)) {
            if ([DateTime]::UtcNow -ge $deadline) {
                break
            }
        }
        if (-not $contextTask.IsCompleted) {
            continue
        }

        $context = $contextTask.GetAwaiter().GetResult()
        $request = $context.Request
        $response = $context.Response

        if ($request.HttpMethod -eq "GET" -and $request.Url.AbsolutePath -eq "/") {
            Write-HttpResponse -Response $response -StatusCode 200 -Text $probePage -ContentType "text/html; charset=utf-8"
            continue
        }

        if ($request.HttpMethod -eq "POST" -and $request.Url.AbsolutePath -eq "/submit") {
            $body = Read-HttpBody -Request $request
            $browserPayload = $body | ConvertFrom-Json
            Write-HttpResponse -Response $response -StatusCode 200 -Text "Collected. You can close this browser window."
            break
        }

        Write-HttpResponse -Response $response -StatusCode 404 -Text "Not found"
    }

    if ($null -eq $browserPayload) {
        throw "Timed out waiting for browser fingerprint data from $prefix"
    }

    $webrtc = Ensure-JsonObject -Object $templateJson -Name "webrtc"
    if ($privateIp) {
        Set-JsonProperty -Object $webrtc -Name "private" -Value $privateIp
        $notes.Add("webrtc.private uses the active local IPv4 address; modern browsers usually hide real WebRTC local IPs behind mDNS.")
    }
    if ($publicIp) {
        Set-JsonProperty -Object $webrtc -Name "public" -Value $publicIp
    } else {
        $notes.Add("webrtc.public kept from template. Run with -FetchPublicIp to query it from an external service.")
    }

    $webgl = Ensure-JsonObject -Object $templateJson -Name "webgl"
    $webglVendor = Get-JsonPropertyValue -Object $browserPayload.webgl -Name "vendor"
    $webglRenderer = Get-JsonPropertyValue -Object $browserPayload.webgl -Name "renderer"
    if ($webglVendor) { Set-JsonProperty -Object $webgl -Name "vendor" -Value $webglVendor }
    if ($webglRenderer) { Set-JsonProperty -Object $webgl -Name "renderer" -Value $webglRenderer }

    $gpuObject = Ensure-JsonObject -Object $templateJson -Name "gpu"
    if ($gpu -and $gpu.Name) {
        Set-JsonProperty -Object $gpuObject -Name "device" -Value $gpu.PNPDeviceID
        Set-JsonProperty -Object $gpuObject -Name "description" -Value $gpu.Name
    } else {
        $notes.Add("gpu kept from template because Windows GPU information was unavailable.")
    }

    if ($browserPayload.webaudio -ne $null) {
        Set-JsonProperty -Object $templateJson -Name "webaudio" -Value ([double]$browserPayload.webaudio)
    } else {
        $notes.Add("webaudio kept from template because OfflineAudioContext was unavailable or blocked.")
    }

    $clientrect = Ensure-JsonObject -Object $templateJson -Name "clientrect"
    if ($browserPayload.clientrect.x -ne $null) { Set-JsonProperty -Object $clientrect -Name "x" -Value ([double]$browserPayload.clientrect.x) }
    if ($browserPayload.clientrect.y -ne $null) { Set-JsonProperty -Object $clientrect -Name "y" -Value ([double]$browserPayload.clientrect.y) }

    $screen = Ensure-JsonObject -Object $templateJson -Name "screen"
    Set-JsonProperty -Object $screen -Name "width" -Value ([double]$browserPayload.screen.width)
    Set-JsonProperty -Object $screen -Name "height" -Value ([double]$browserPayload.screen.height)
    Set-JsonProperty -Object $screen -Name "colorDepth" -Value ([double]$browserPayload.screen.colorDepth)
    Set-JsonProperty -Object $screen -Name "availWidth" -Value ([double]$browserPayload.screen.availWidth)
    Set-JsonProperty -Object $screen -Name "availHeight" -Value ([double]$browserPayload.screen.availHeight)

    $mobile = Ensure-JsonObject -Object $templateJson -Name "mobile"
    Set-JsonProperty -Object $mobile -Name "touchsupport" -Value ([double]$browserPayload.maxTouchPoints)

    $hardware = Ensure-JsonObject -Object $templateJson -Name "hardware"
    if ($browserPayload.hardwareConcurrency -ne $null) {
        Set-JsonProperty -Object $hardware -Name "concurrency" -Value ([double]$browserPayload.hardwareConcurrency)
    } elseif ($cpu -and $cpu.NumberOfLogicalProcessors) {
        Set-JsonProperty -Object $hardware -Name "concurrency" -Value ([double]$cpu.NumberOfLogicalProcessors)
    }
    if ($browserPayload.deviceMemory -ne $null) {
        Set-JsonProperty -Object $hardware -Name "memory" -Value ([double]$browserPayload.deviceMemory)
    } elseif ($computer -and $computer.TotalPhysicalMemory) {
        $gb = [Math]::Round(([double]$computer.TotalPhysicalMemory / 1GB), 0)
        Set-JsonProperty -Object $hardware -Name "memory" -Value ([double]$gb)
        $notes.Add("hardware.memory inferred from Windows physical RAM because navigator.deviceMemory was unavailable.")
    }

    $clientHint = Ensure-JsonObject -Object $templateJson -Name "clientHint"
    $hintPlatform = Get-FirstValue -Values @((Get-JsonPropertyValue -Object $browserPayload.clientHints -Name "platform"), "Windows")
    Set-JsonProperty -Object $clientHint -Name "platform" -Value $hintPlatform
    Set-JsonProperty -Object $clientHint -Name "navigator.platform" -Value $browserPayload.platform

    $platformVersion = Get-JsonPropertyValue -Object $browserPayload.clientHints -Name "platformVersion"
    if ($platformVersion) {
        Set-JsonProperty -Object $clientHint -Name "platform_version" -Value $platformVersion
    } elseif ($os -and $os.Version) {
        Set-JsonProperty -Object $clientHint -Name "platform_version" -Value $os.Version
        $notes.Add("clientHint.platform_version inferred from Windows OS version because browser high-entropy client hints were unavailable.")
    }

    $uaFullVersion = Get-FirstValue -Values @((Get-JsonPropertyValue -Object $browserPayload.clientHints -Name "uaFullVersion"), $chromeVersion)
    if ($uaFullVersion) {
        Set-JsonProperty -Object $clientHint -Name "ua_full_version" -Value $uaFullVersion
    }
    $mobileValue = Get-FirstValue -Values @((Get-JsonPropertyValue -Object $browserPayload.clientHints -Name "mobile"), "?0")
    Set-JsonProperty -Object $clientHint -Name "mobile" -Value $mobileValue
    $architecture = Get-JsonPropertyValue -Object $browserPayload.clientHints -Name "architecture"
    $bitness = Get-JsonPropertyValue -Object $browserPayload.clientHints -Name "bitness"
    if ($architecture) { Set-JsonProperty -Object $clientHint -Name "architecture" -Value $architecture }
    if ($bitness) { Set-JsonProperty -Object $clientHint -Name "bitness" -Value $bitness }

    $languages = Ensure-JsonObject -Object $templateJson -Name "languages"
    $languageArray = @($browserPayload.languages | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($languageArray.Count -gt 0) {
        Set-JsonProperty -Object $languages -Name "js" -Value ($languageArray -join ",")
        Set-JsonProperty -Object $languages -Name "http" -Value (Convert-AcceptLanguage -Languages $languageArray)
    }

    $software = Ensure-JsonObject -Object $templateJson -Name "software"
    Set-JsonProperty -Object $software -Name "cookie" -Value ($(if ($browserPayload.cookieEnabled) { "yes" } else { "no" }))
    Set-JsonProperty -Object $software -Name "java" -Value ($(if ($browserPayload.javaEnabled) { "yes" } else { "no" }))
    $dntValue = "no"
    if ($browserPayload.doNotTrack -eq "1" -or $browserPayload.doNotTrack -eq "yes") {
        $dntValue = "yes"
    }
    Set-JsonProperty -Object $software -Name "dnt" -Value $dntValue

    if ($AskGeolocation -and $browserPayload.geolocation) {
        $position = Ensure-JsonObject -Object $templateJson -Name "position"
        Set-JsonProperty -Object $position -Name "longitude" -Value ([double]$browserPayload.geolocation.longitude)
        Set-JsonProperty -Object $position -Name "latitude" -Value ([double]$browserPayload.geolocation.latitude)
        if ($browserPayload.geolocation.altitude -ne $null) {
            Set-JsonProperty -Object $position -Name "altitude" -Value ([double]$browserPayload.geolocation.altitude)
        }
        if ($browserPayload.geolocation.accuracy -ne $null) {
            Set-JsonProperty -Object $position -Name "accuracy" -Value ([double]$browserPayload.geolocation.accuracy)
        }
    } else {
        $notes.Add("position kept from template. Run with -AskGeolocation and approve browser permission to collect it.")
    }

    if ($browserPayload.detectedFonts) {
        $notes.Add("Detected common fonts: " + (($browserPayload.detectedFonts | ForEach-Object { [string]$_ }) -join ", "))
    }
    $notes.Add("canvas.noise is an injection parameter, not a directly collectable host fingerprint; kept from template.")
    $notes.Add("font.removefont is policy data, not a full host font fingerprint; kept from template.")
    $notes.Add("tls.* cannot be observed from browser JavaScript; kept from template.")

    $outputFullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $outputDir = Split-Path -Parent $outputFullPath
    if (-not (Test-Path -LiteralPath $outputDir)) {
        New-Item -ItemType Directory -Path $outputDir | Out-Null
    }

    $templateJson | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $outputFullPath -Encoding UTF8
    $notesPath = Join-Path $ScriptDir ((Split-Path -Leaf $outputFullPath) + ".notes.txt")
    @(
        "Template: $TemplatePath",
        "Output: $outputFullPath",
        "Chrome: $ChromePath",
        "Collected at: $((Get-Date).ToString('s'))",
        "",
        "Notes:",
        ($notes | ForEach-Object { "- $_" })
    ) | Set-Content -LiteralPath $notesPath -Encoding UTF8

    Write-Host "Wrote fingerprint: $outputFullPath"
    Write-Host "Wrote notes:       $notesPath"
} finally {
    if ($listener.IsListening) {
        $listener.Stop()
    }
    $listener.Close()

    if (-not $KeepBrowserOpen -and $browserProcess -and -not $browserProcess.HasExited) {
        try { $browserProcess.CloseMainWindow() | Out-Null } catch {}
    }
}
