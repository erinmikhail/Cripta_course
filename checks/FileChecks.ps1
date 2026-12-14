function Send-FileRequest([string]$method, [string]$path, [string]$token = '', [byte[]]$body) {
    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($method), $path)
    if ($token) {
        $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)
    }
    if ($null -ne $body) {
        $request.Content = [System.Net.Http.ByteArrayContent]::new($body)
        $request.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
    }
    try { $client.SendAsync($request).GetAwaiter().GetResult() }
    finally { $request.Dispose() }
}

function Add-CheckedFile([string]$token, [byte[]]$bytes) {
    $response = Send-FileRequest 'POST' '/files?name=report.pdf' $token $bytes
    Assert-Status $response 201 'upload'
    $file = Read-Json $response
    if ($file.name -cne 'report.pdf' -or $file.sizeBytes -ne $bytes.Length -or
        $file.path -cne "/$($file.id)/report.pdf" -or $response.Headers.Location.OriginalString -cne "/files/$($file.id)") {
        throw 'Upload metadata or location is incorrect.'
    }
    $file
}

function Assert-FileList([string]$token, $expected) {
    $response = Send-FileRequest 'GET' '/files' $token
    Assert-Status $response 200 'list files'
    $listed = @(Read-Json $response)
    if ($null -eq $expected) {
        if ($listed.Count -ne 0) { throw 'Expected an empty file list.' }
    } elseif ($listed.Count -ne 1 -or $listed[0].id -ne $expected.id -or
        $listed[0].name -cne $expected.name -or $listed[0].path -cne $expected.path -or
        $listed[0].sizeBytes -ne $expected.sizeBytes) {
        throw 'File list did not contain exactly the expected file and metadata.'
    }
}

function Assert-FileContent([string]$token, [string]$id, [byte[]]$expected) {
    $response = Send-FileRequest 'GET' "/files/$id" $token
    Assert-Status $response 200 'download own file'
    $actual = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
    if ($response.Content.Headers.ContentType.MediaType -ne 'application/octet-stream' -or
        $response.Content.Headers.ContentLength -ne $expected.Length -or
        [Convert]::ToHexString($actual) -cne [Convert]::ToHexString($expected)) {
        throw 'Download length, media type or bytes differ.'
    }
}

function Wait-ForUploadState([string]$folder, [bool]$exists) {
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $active = @(Get-ChildItem -LiteralPath $folder -Filter '*.upload' -Force).Count -gt 0
        if ($active -eq $exists) { return }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Temporary upload state did not become $exists."
}

function Test-InterruptedUpload([string]$token, [Guid]$ownerId) {
    $folder = Join-Path (Join-Path $dataPath 'files') $ownerId.ToString('N')
    $connection = [System.Net.Sockets.TcpClient]::new()
    try {
        $connection.Connect($server.Uri.Host, $server.Uri.Port)
        $request = @(
            'POST /files?name=partial.bin HTTP/1.1'
            "Host: $($server.Uri.Authority)"
            "Authorization: Bearer $token"
            'Content-Type: application/octet-stream'
            'Content-Length: 65536'
            ''
            'partial'
        ) -join "`r`n"
        $connection.GetStream().Write([System.Text.Encoding]::ASCII.GetBytes($request))
        Wait-ForUploadState $folder $true
    } finally {
        $connection.Dispose()
    }
    Wait-ForUploadState $folder $false
}

function Test-FileRoutes([string]$firstToken, [string]$secondToken, [Guid]$firstOwnerId) {
    $firstBytes = [byte[]]::new(65537)
    [Random]::new(42).NextBytes($firstBytes)
    $secondBytes = [byte[]]@(255, 0, 17, 128)
    Assert-FileList $firstToken $null
    Assert-FileList $secondToken $null
    $firstFile = Add-CheckedFile $firstToken $firstBytes
    $secondFile = Add-CheckedFile $secondToken $secondBytes
    if ($firstFile.id -eq $secondFile.id) { throw 'File IDs must be distinct.' }

    Assert-FileList $firstToken $firstFile
    Assert-FileList $secondToken $secondFile
    foreach ($method in @('GET', 'DELETE')) {
        Assert-Status (Send-FileRequest $method "/files/$($firstFile.id)" $secondToken) 404 'second user accessing first file'
        Assert-Status (Send-FileRequest $method "/files/$($secondFile.id)" $firstToken) 404 'first user accessing second file'
        Assert-Status (Send-FileRequest $method "/files/$($firstFile.id)") 401 'file access without token'
    }
    Assert-Status (Send-FileRequest 'GET' '/files') 401 'listing without token'
    Assert-Status (Send-FileRequest 'POST' '/files?name=report.pdf' '' $firstBytes) 401 'upload without token'
    Assert-Status (Send-FileRequest 'GET' '/files' 'invalid') 401 'listing with invalid token'
    Assert-Status (Send-FileRequest 'POST' '/files?name=folder%2Freport.pdf' $firstToken $firstBytes) 400 'invalid file name'
    Assert-Status (Send-FileRequest 'POST' '/files?name=empty.bin' $firstToken ([byte[]]::new(0))) 400 'empty upload'
    Test-InterruptedUpload $firstToken $firstOwnerId
    Assert-FileList $firstToken $firstFile
    Assert-FileContent $firstToken $firstFile.id $firstBytes
    Assert-FileContent $secondToken $secondFile.id $secondBytes

    Assert-Status (Send-FileRequest 'DELETE' "/files/$($firstFile.id)" $firstToken) 204 'delete own file'
    Assert-Status (Send-FileRequest 'GET' "/files/$($firstFile.id)" $firstToken) 404 'download removed file'
    Assert-Status (Send-FileRequest 'DELETE' "/files/$($firstFile.id)" $firstToken) 404 'repeat deletion'
    Assert-FileList $firstToken $null
    Assert-FileList $secondToken $secondFile
    $persistedFile = Add-CheckedFile $firstToken $firstBytes
    Write-Host 'Upload, list, download, delete, interrupted upload and two-user isolation checks passed.'
    @{ First = $persistedFile; FirstBytes = $firstBytes; Second = $secondFile; SecondBytes = $secondBytes }
}

function Test-FilesAfterRestart($files, [string]$password) {
    $first = Read-Json (Send-Credentials '/auth/login' 'Michael' $password)
    $second = Read-Json (Send-Credentials '/auth/login' 'Anna' $password)
    Assert-FileList $first.accessToken $files.First
    Assert-FileList $second.accessToken $files.Second
    Assert-FileContent $first.accessToken $files.First.id $files.FirstBytes
    Assert-FileContent $second.accessToken $files.Second.id $files.SecondBytes
    Write-Host 'Both users retained their files and exact bytes after restart.'
}
