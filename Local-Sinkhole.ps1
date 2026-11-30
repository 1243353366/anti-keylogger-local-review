[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)]
    [int]$Port = 8766,
    [ValidateRange(1, 1000)]
    [int]$MaxRequests = 50,
    [ValidateRange(1, 600)]
    [int]$MaxSeconds = 120,
    [string]$LogPath = (Join-Path $PWD 'local-sinkhole-events.jsonl')
)

$ErrorActionPreference = 'Stop'

# Defensive local lab sink only: loopback bind, no domain mapping, no TLS,
# no payload collection, no upstream forwarding, and prompt fixed responses.
$prefix = "http://127.0.0.1:$Port/"
$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add($prefix)
$clock = [System.Diagnostics.Stopwatch]::StartNew()
$requestCount = 0

try {
    $listener.Start()
    Write-Output "Local sinkhole listening at $prefix"
    Write-Output "Bounded to $MaxRequests requests or $MaxSeconds seconds. Press Ctrl+C to stop sooner."
    Write-Output "Metadata log: $LogPath"
    Write-Output 'Only timestamp, HTTP method, Host header, and declared content length are logged. Request bodies, paths, query strings, cookies, and authorization headers are not read or stored.'
    Write-Output 'Responses are immediate and generic; this does not emulate a service or guarantee that a client believes data was delivered.'

    while ($listener.IsListening -and $requestCount -lt $MaxRequests -and $clock.Elapsed.TotalSeconds -lt $MaxSeconds) {
        $pending = $listener.GetContextAsync()
        if (-not $pending.Wait(500)) {
            continue
        }

        $context = $pending.GetAwaiter().GetResult()
        $requestCount++
        $request = $context.Request
        $response = $context.Response

        # Host is client-supplied metadata. Bound its length and serialize as JSONL.
        $hostHeader = [string]$request.Headers['Host']
        if ($hostHeader.Length -gt 255) {
            $hostHeader = $hostHeader.Substring(0, 255)
        }
        $event = [pscustomobject]@{
            TimestampUtc = [DateTime]::UtcNow.ToString('o')
            Method = [string]$request.HttpMethod
            Host = $hostHeader
            DeclaredContentLength = [long]$request.ContentLength64
        }
        $event | ConvertTo-Json -Compress | Add-Content -LiteralPath $LogPath -Encoding UTF8

        try {
            $response.StatusCode = 204
            $response.KeepAlive = $false
            $response.Headers['Cache-Control'] = 'no-store'
            $response.Headers['X-Content-Type-Options'] = 'nosniff'
            $response.Headers['Referrer-Policy'] = 'no-referrer'
        } finally {
            $response.Close()
        }

        Write-Output ("Observed local request {0}/{1}: method={2}, host={3}" -f $requestCount, $MaxRequests, $request.HttpMethod, $hostHeader)
    }
} catch [System.Net.HttpListenerException] {
    throw "Could not start or continue the loopback sink at $prefix. $($_.Exception.Message)"
} finally {
    if ($listener.IsListening) {
        $listener.Stop()
    }
    $listener.Close()
}

Write-Output "Local sinkhole stopped. Requests observed: $requestCount."
