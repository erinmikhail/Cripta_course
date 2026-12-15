## CipherStore

Ерин Михаил М8О-313БВ-24

Курсовой проект по основам криптографии, вариант 7. Консольный клиент шифрует файлы с помощью Camellia или Serpent, а сервер хранит зашифрованные данные отдельно для каждого пользователя.

### запуск на Windows

Надо .NET 10 SDK и два терминала PowerShell. Команды запускаются из дириктории проекта.

В первом терминале собирается решение и запуск сервер.

```powershell
dotnet build CipherStore.slnx -c Release
dotnet run --project CipherStore.Server -c Release --no-build -- --urls http://127.0.0.1:5000
```

Когда сервер выведет `Now listening on: http://127.0.0.1:5000`, открыть второй терминал там же и запустить клиент.

```powershell
dotnet .\CipherStore.Client\bin\Release\net10.0\CipherStore.Client.dll --server http://127.0.0.1:5000
```