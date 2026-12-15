$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'FileChecks.ps1')
. (Join-Path $PSScriptRoot 'ClientChecks.ps1')
$serverDll = Join-Path $PSScriptRoot '../CipherStore.Server/bin/Release/net10.0/CipherStore.Server.dll'
$serverDll = (Resolve-Path -LiteralPath $serverDll).Path
$work = [System.IO.Directory]::CreateTempSubdirectory('cipherstore-auth-').FullName
$dataPath = Join-Path $work 'data'
$server = $null
$client = $null

function Start-CheckServer([int]$lifetime) {
    $stdout = Join-Path $work "server-$lifetime.log"
    $stderr = Join-Path $work "server-$lifetime.err"
    $process = Start-Process -FilePath (Get-Command dotnet).Source -WindowStyle Hidden -PassThru `
        -ArgumentList @("`"$serverDll`"", '--urls', 'http://127.0.0.1:0') `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
        -Environment @{
            CipherStore__DataDirectory = $dataPath
            CipherStore__TokenLifetimeSeconds = "$lifetime"
            'Logging__LogLevel__Microsoft.Hosting.Lifetime' = 'Information'
        }
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        do {
            if ($process.HasExited) { throw "Server exited: $(Get-Content -LiteralPath $stderr -Raw)" }
            $log = Get-Content -LiteralPath $stdout -Raw
            if ($log -match 'Now listening on: (http://127\.0\.0\.1:[0-9]+)') {
                return @{ Process = $process; Uri = [Uri]$Matches[1] }
            }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $deadline)
        $errorLog = Get-Content -LiteralPath $stderr -Raw
        throw "Server did not start listening. Output: $log Error: $errorLog"
    } catch {
        Stop-CheckServer $process
        throw
    }
}

function Stop-CheckServer($process) {
    if ($null -ne $process -and !$process.HasExited) {
        $process.Kill()
        if (!$process.WaitForExit(5000)) { throw 'Server did not stop.' }
    }
}

function New-JsonContent($body) {
    [System.Net.Http.StringContent]::new(
        (ConvertTo-Json -InputObject $body -Compress), [System.Text.Encoding]::UTF8, 'application/json')
}

function Send-Credentials([string]$route, [string]$login, [string]$password) {
    $content = New-JsonContent @{ login = $login; password = $password }
    $client.PostAsync($route, $content).GetAwaiter().GetResult()
}

function Get-CurrentUser([string]$token = '') {
    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, '/auth/me')
    if ($token) {
        $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)
    }
    $client.SendAsync($request).GetAwaiter().GetResult()
}

function Assert-Status($response, [int]$expected, [string]$scenario) {
    if ([int]$response.StatusCode -ne $expected) {
        throw "${scenario}: expected HTTP $expected, got $([int]$response.StatusCode)."
    }
}

function Read-Json($response) {
    $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
}

try {
    $password = 'sample-pass-12345'
    $server = Start-CheckServer 3600
    $client = [System.Net.Http.HttpClient]::new()
    $client.BaseAddress = $server.Uri

    Assert-Status (Send-Credentials '/auth/register' 'Michael' $password) 201 'registration'
    Assert-Status (Send-Credentials '/auth/register' 'michael' $password) 409 'case-insensitive duplicate'
    Assert-Status (Send-Credentials '/auth/register' 'Other' 'short') 400 'invalid registration'
    $first = $client.PostAsync('/auth/register', (New-JsonContent @{ login = 'Anna'; password = $password }))
    $second = $client.PostAsync('/auth/register', (New-JsonContent @{ login = 'ANNA'; password = $password }))
    $statuses = @([int]$first.GetAwaiter().GetResult().StatusCode, [int]$second.GetAwaiter().GetResult().StatusCode)
    if (($statuses | Sort-Object) -join ',' -ne '201,409') { throw "Unexpected concurrent results: $statuses." }

    $storedText = Get-Content -LiteralPath (Join-Path $dataPath 'users.json') -Raw
    $users = @($storedText | ConvertFrom-Json)
    $account = $users | Where-Object login -eq 'Michael'
    if ($users.Count -ne 2 -or $storedText.Contains($password) -or
        @($users | Where-Object { !$_.passwordHash }).Count -ne 0 -or
        $users[0].passwordHash -eq $users[1].passwordHash) {
        throw 'Password hashes or persisted accounts did not match expectations.'
    }

    Assert-Status (Send-Credentials '/auth/login' 'Michael' 'wrong-password') 401 'wrong password'
    Assert-Status (Send-Credentials '/auth/login' 'Unknown' $password) 401 'unknown login'
    $login = Send-Credentials '/auth/login' 'MICHAEL' $password
    Assert-Status $login 200 'valid login'
    $session = Read-Json $login
    if ($session.accessToken.Length -ne 43 -or [DateTimeOffset]$session.expiresAt -le [DateTimeOffset]::UtcNow) {
        throw 'Invalid token or expiration in login response.'
    }
    $me = Get-CurrentUser $session.accessToken
    Assert-Status $me 200 'valid token'
    $user = Read-Json $me
    if ($user.id -ne $account.id -or $user.login -cne 'Michael') { throw 'The token resolved to the wrong user.' }

    $otherLogin = Send-Credentials '/auth/login' 'anna' $password
    Assert-Status $otherLogin 200 'second user login'
    $otherSession = Read-Json $otherLogin
    $otherMe = Get-CurrentUser $otherSession.accessToken
    Assert-Status $otherMe 200 'second user token'
    $otherUser = Read-Json $otherMe
    if ($otherUser.id -eq $user.id -or $otherUser.login -ine 'Anna') { throw 'The two tokens did not resolve to distinct accounts.' }

    $missing = Get-CurrentUser
    Assert-Status $missing 401 'missing token'
    if ($missing.Headers.WwwAuthenticate.Scheme -notcontains 'Bearer') { throw 'Bearer challenge was missing.' }
    $replacement = if ($session.accessToken[0] -eq 'A') { 'B' } else { 'A' }
    Assert-Status (Get-CurrentUser ($replacement + $session.accessToken.Substring(1))) 401 'modified token'
    Write-Output 'Registration, concurrent duplicate, stored hashes, login and token checks passed.'
    $files = Test-FileRoutes $session.accessToken $otherSession.accessToken ([Guid]$user.id)
    Test-ConsoleClients

    $client.Dispose()
    Stop-CheckServer $server.Process
    Test-UnavailableClient $server.Uri
    $server = Start-CheckServer 2
    $client = [System.Net.Http.HttpClient]::new()
    $client.BaseAddress = $server.Uri
    Assert-Status (Get-CurrentUser $session.accessToken) 401 'token from previous process'
    $login = Send-Credentials '/auth/login' 'Michael' $password
    Assert-Status $login 200 'login after restart'
    $shortSession = Read-Json $login
    Assert-Status (Get-CurrentUser $shortSession.accessToken) 200 'new token after restart'
    Start-Sleep -Milliseconds 2200
    Assert-Status (Get-CurrentUser $shortSession.accessToken) 401 'expired token'
    Write-Output 'User persistence, token invalidation on restart and token expiration checks passed.'
    Test-FilesAfterRestart $files $password
} finally {
    if ($null -ne $client) { $client.Dispose() }
    if ($null -ne $server) { Stop-CheckServer $server.Process }
    $resolved = (Resolve-Path -LiteralPath $work).Path
    $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    if ($resolved -eq $work -and $resolved.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and
        (Split-Path -Leaf $resolved).StartsWith('cipherstore-auth-', [StringComparison]::Ordinal)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
