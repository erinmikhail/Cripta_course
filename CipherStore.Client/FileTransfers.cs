using CipherStore.Core;

namespace CipherStore.Client;

internal static class FileTransfers
{
    private const int BufferSize = 64 * 1024;

    public static async Task UploadAsync(ServerApi api, string path, IBlockCipher cipher)
    {
        await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, useAsync: true);
        var temporaryPath = Path.Combine(Path.GetTempPath(), $"cipherstore-{Guid.NewGuid():N}.tmp");
        await using var encrypted = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
            BufferSize, FileOptions.Asynchronous | FileOptions.DeleteOnClose);

        await CbcFileCipher.EncryptAsync(input, encrypted, cipher);
        encrypted.Position = 0;
        await api.UploadAsync(Path.GetFileName(path), encrypted);
    }

    public static async Task DownloadAsync(ServerApi api, Guid id, string path, IBlockCipher cipher)
    {
        var destination = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(destination)
            ?? throw new ArgumentException("Укажи путь к файлу назначения.");
        var temporaryPath = Path.Combine(directory, $".cipherstore-{Guid.NewGuid():N}.tmp");
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        using var response = await api.OpenDownloadAsync(id, timeout.Token);
        await using var encrypted = await response.Content.ReadAsStreamAsync(timeout.Token);
        var created = false;

        try
        {
            await using (var output = new FileStream(
                temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize, useAsync: true))
            {
                created = true;
                await CbcFileCipher.DecryptAsync(encrypted, output, cipher, timeout.Token);
            }

            timeout.Token.ThrowIfCancellationRequested();
            File.Move(temporaryPath, destination);
        }
        finally
        {
            if (created)
            {
                File.Delete(temporaryPath);
            }
        }
    }
}
