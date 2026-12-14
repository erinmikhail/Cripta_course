using System.Text.Json;

namespace CipherStore.Server.Auth;

internal sealed record UserAccount(Guid Id, string Login, string PasswordHash);

internal sealed class UserStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly string _filePath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public UserStore(string directory)
    {
        var storage = Directory.CreateDirectory(directory);
        _filePath = Path.Combine(storage.FullName, "users.json");
    }

    public async Task<UserAccount?> FindAsync(string login, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var accounts = await ReadAsync(cancellationToken);
            return FindByLogin(accounts, login);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> TryAddAsync(UserAccount account, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var accounts = await ReadAsync(cancellationToken);
            if (FindByLogin(accounts, account.Login) is not null)
            {
                return false;
            }

            accounts.Add(account);
            await SaveAsync(accounts, cancellationToken);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static UserAccount? FindByLogin(List<UserAccount> accounts, string login) =>
        accounts.Find(account => string.Equals(account.Login, login, StringComparison.OrdinalIgnoreCase));

    private async Task<List<UserAccount>> ReadAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(
                _filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
            return await JsonSerializer.DeserializeAsync<List<UserAccount>>(stream, JsonOptions, cancellationToken)
                ?? throw new InvalidDataException("The user store does not contain an account list.");
        }
        catch (FileNotFoundException)
        {
            return [];
        }
    }

    private async Task SaveAsync(List<UserAccount> accounts, CancellationToken cancellationToken)
    {
        var temporaryPath = $"{_filePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            await using (var stream = new FileStream(
                temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, useAsync: true))
            {
                await JsonSerializer.SerializeAsync(stream, accounts, JsonOptions, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, _filePath, overwrite: true);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }
}
