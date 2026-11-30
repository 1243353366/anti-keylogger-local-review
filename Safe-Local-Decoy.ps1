[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)]
    [int]$Port = 8765,
    [ValidateRange(1, 100)]
    [int]$MaxRequests = 20,
    [ValidateRange(1, 300)]
    [int]$MaxSeconds = 60
)

$ErrorActionPreference = 'Stop'

# This deliberately binds to IPv4 loopback only. It is a safe local demo,
# not an Internet-facing honeypot or tarpit.
$prefix = "http://127.0.0.1:$Port/"
$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add($prefix)

$html = @'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Example Service Portal</title>
</head>
<body>
  <main>
    <h1>Example Service Portal</h1>
    <p>This is a static local decoy page. It does not authenticate users or collect data.</p>
  </main>
</body>
</html>
'@
$body = [System.Text.Encoding]::UTF8.GetBytes($html)
$clock = [System.Diagnostics.Stopwatch]::StartNew()
$requestCount = 0

try {
    $listener.Start()
    Write-Output "Local-only decoy listening at $prefix"
    Write-Output "Will stop after at most $MaxRequests requests or $MaxSeconds seconds. Press Ctrl+C to stop sooner."
    Write-Output 'No request body, query string, headers, cookies, or credentials are read or saved.'

    while ($listener.IsListening -and $requestCount -lt $MaxRequests -and $clock.Elapsed.TotalSeconds -lt $MaxSeconds) {
        $pending = $listener.GetContextAsync()
        if (-not $pending.Wait(500)) {
            continue
        }

        $context = $pending.GetAwaiter().GetResult()
        $requestCount++
        $response = $context.Response
        try {
            $response.StatusCode = 200
            $response.ContentType = 'text/html; charset=utf-8'
            $response.ContentLength64 = $body.Length
            $response.KeepAlive = $false
            $response.Headers['Cache-Control'] = 'no-store'
            $response.Headers['X-Content-Type-Options'] = 'nosniff'
            $response.Headers['Referrer-Policy'] = 'no-referrer'
            $response.Headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            $response.OutputStream.Write($body, 0, $body.Length)
        } finally {
            $response.Close()
        }

        Write-Output ("Served static page {0}/{1} at {2:u}" -f $requestCount, $MaxRequests, [DateTime]::UtcNow)
    }
} catch [System.Net.HttpListenerException] {
    throw "Could not start or continue the local decoy listener at $prefix. $($_.Exception.Message)"
} finally {
    if ($listener.IsListening) {
        $listener.Stop()
    }
    $listener.Close()
}

Write-Output "Local decoy stopped. Requests served: $requestCount."
