function Invoke-ClientMenu([Uri]$address, [string[]]$commands) {
    $start = [System.Diagnostics.ProcessStartInfo]::new((Get-Command dotnet).Source)
    $dll = Join-Path $PSScriptRoot '../CipherStore.Client/bin/Release/net10.0/CipherStore.Client.dll'
    $start.ArgumentList.Add((Resolve-Path -LiteralPath $dll).Path)
    $start.ArgumentList.Add('--server')
    $start.ArgumentList.Add($address.AbsoluteUri)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $start.StandardInputEncoding = $utf8
    $start.StandardOutputEncoding = $utf8
    $start.StandardErrorEncoding = $utf8

    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.WriteLine(($commands -join [Environment]::NewLine))
        $process.StandardInput.Close()
        if (!$process.WaitForExit(20000)) {
            $process.Kill()
            $process.WaitForExit(5000) | Out-Null
            throw 'The console client did not exit.'
        }
        $output = $stdout.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw "Client exited with $($process.ExitCode): $($stderr.GetAwaiter().GetResult())" }
        $output
    } finally {
        $process.Dispose()
    }
}

function Assert-MenuText([string]$output, [string[]]$messages) {
    foreach ($message in $messages) {
        if (!$output.Contains($message)) { throw "Missing menu message: $message. Output: $output" }
    }
}

function Test-ConsoleClients {
    $password = 'client-test-password'
    $original = [byte[]]::new(4103)
    [Random]::new(303).NextBytes($original)
    $source = Join-Path $work 'исходный файл.bin'
    $occupied = Join-Path $work 'existing.bin'
    $sentinel = [byte[]]@(9, 8, 7)
    [IO.File]::WriteAllBytes($source, $original)
    [IO.File]::WriteAllBytes($occupied, $sentinel)

    foreach ($case in @(
        @{ Login = 'client-camellia'; Algorithm = '1'; Key = '0123456789ABCDEFFEDCBA9876543210' }
        @{ Login = 'client-serpent'; Algorithm = '2'; Key = '000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F' }
    )) {
        $destination = Join-Path $work "$($case.Login).bin"
        $missing = Join-Path $work 'missing.bin'
        $output = Invoke-ClientMenu $server.Uri @(
            '1', $case.Login, $password, '2', $case.Login, $password,
            '2', $missing,
            '2', $source, $case.Algorithm, 'wrong-key-format',
            '2', ('"{0}"' -f $source), $case.Algorithm, $case.Key,
            '1',
            '3', '1', $occupied,
            '3', '1', ('"{0}"' -f $destination), $case.Algorithm, $case.Key,
            '5', '0'
        )
        Assert-MenuText $output @(
            'Учётная запись создана.', 'Вход выполнен.', 'Исходный файл не найден.',
            'Ключ должен содержать', 'Файл загружен.', 'исходный файл.bin',
            'Файл назначения уже существует.', 'Файл скачан и расшифрован.'
        )
        if ($output.Contains($password) -or $output.Contains($case.Key)) { throw 'The client printed a password or key.' }
        if ([Convert]::ToHexString([IO.File]::ReadAllBytes($destination)) -cne [Convert]::ToHexString($original) -or
            [Convert]::ToHexString([IO.File]::ReadAllBytes($occupied)) -cne [Convert]::ToHexString($sentinel)) {
            throw 'The recovered or existing file has unexpected bytes.'
        }

        $session = Read-Json (Send-Credentials '/auth/login' $case.Login $password)
        $files = @(Read-Json (Send-FileRequest 'GET' '/files' $session.accessToken))
        if ($files.Count -ne 1 -or $files[0].name -cne 'исходный файл.bin') { throw 'Unexpected list for the client account.' }
        $response = Send-FileRequest 'GET' "/files/$($files[0].id)" $session.accessToken
        Assert-Status $response 200 'inspect encrypted upload'
        $stored = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if ($stored.Length -ne 4128 -or [Convert]::ToHexString($stored) -ceq [Convert]::ToHexString($original)) {
            throw 'The server did not store the expected encrypted payload.'
        }

        $output = Invoke-ClientMenu $server.Uri @(
            '2', $case.Login, 'wrong-password', '2', $case.Login, $password,
            '4', '1', 'y', '1', '0'
        )
        Assert-MenuText $output @('Неверный логин или пароль.', 'Вход выполнен.', 'Файл удалён.', 'Список файлов пуст.')
        Assert-Status (Send-FileRequest 'GET' "/files/$($files[0].id)" $session.accessToken) 404 'file deleted through menu'
        Write-Host "$($case.Login): complete console workflow and exact recovery passed."
    }

    $corrupt = Join-Path $work 'corrupt-result.bin'
    Assert-Status (Send-FileRequest 'POST' '/files?name=corrupt.bin' $session.accessToken ([byte[]]::new(17))) 201 'store truncated ciphertext'
    $output = Invoke-ClientMenu $server.Uri @(
        '2', $case.Login, $password, '3', '1', $corrupt, $case.Algorithm, $case.Key, '0'
    )
    Assert-MenuText $output @('Не удалось расшифровать файл.')
    if ((Test-Path -LiteralPath $corrupt) -or
        @(Get-ChildItem -LiteralPath $work -Filter '.cipherstore-*.tmp' -Force).Count -ne 0) {
        throw 'A failed download left a final or temporary output file.'
    }
    Write-Host 'A truncated ciphertext was reported and the output was cleaned up.'
}

function Test-UnavailableClient([Uri]$address) {
    $output = Invoke-ClientMenu $address @('2', 'client-camellia', 'client-test-password', '0')
    Assert-MenuText $output @('Сервер недоступен.')
    Write-Host 'The console handled an unavailable server and exited normally.'
}
