using System.Buffers.Binary;
using System.Text;

namespace CipherStore.Server.Files;

internal sealed record StoredFile(Guid Id, string Name, string Path, long SizeBytes);
internal sealed record StoredDownload(StoredFile File, FileStream Content);

internal sealed class UserFileStore(string dataDirectory)
{
    public const int MaximumNameLength = 255;
    private const int BufferSize = 64 * 1024;
    private readonly string _root = Path.GetFullPath(Path.Combine(dataDirectory, "files"));

    public async Task<StoredFile?> SaveAsync(
        Guid ownerId, string name, Stream content, CancellationToken cancellationToken)
    {
        var directory = Directory.CreateDirectory(OwnerDirectory(ownerId)).FullName;
        var id = Guid.NewGuid();
        var temporaryPath = Path.Combine(directory, $".{id:N}.upload");
        var nameBytes = Encoding.UTF8.GetBytes(name);
        var lengthHeader = new byte[sizeof(ushort)];
        BinaryPrimitives.WriteUInt16LittleEndian(lengthHeader, (ushort)nameBytes.Length);

        try
        {
            long payloadSize;
            await using (var stream = new FileStream(
                temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize, useAsync: true))
            {
                await stream.WriteAsync(lengthHeader, cancellationToken);
                await stream.WriteAsync(nameBytes, cancellationToken);
                await content.CopyToAsync(stream, cancellationToken);
                payloadSize = stream.Position - lengthHeader.Length - nameBytes.Length;
                await stream.FlushAsync(cancellationToken);
            }

            if (payloadSize == 0)
            {
                return null;
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, FilePath(ownerId, id));
            return DescribeFile(id, name, payloadSize);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }

    public async Task<List<StoredFile>> ListAsync(Guid ownerId, CancellationToken cancellationToken)
    {
        var files = new List<StoredFile>();
        var directory = OwnerDirectory(ownerId);
        if (!Directory.Exists(directory))
        {
            return files;
        }

        foreach (var path in Directory.EnumerateFiles(directory, "*.blob"))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out var id) &&
                await OpenAsync(ownerId, id, cancellationToken) is { } download)
            {
                await using var content = download.Content;
                files.Add(download.File);
            }
        }

        return files;
    }

    public async Task<StoredDownload?> OpenAsync(Guid ownerId, Guid id, CancellationToken cancellationToken)
    {
        FileStream stream;
        try
        {
            stream = new FileStream(
                FilePath(ownerId, id), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                BufferSize, useAsync: true);
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        try
        {
            var lengthHeader = new byte[sizeof(ushort)];
            await stream.ReadExactlyAsync(lengthHeader, cancellationToken);
            var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(lengthHeader);
            if (nameLength == 0 || nameLength > Encoding.UTF8.GetMaxByteCount(MaximumNameLength))
            {
                throw new InvalidDataException("Invalid stored file name length.");
            }

            var nameBytes = new byte[nameLength];
            await stream.ReadExactlyAsync(nameBytes, cancellationToken);
            var file = DescribeFile(id, Encoding.UTF8.GetString(nameBytes), stream.Length - stream.Position);
            return new StoredDownload(file, stream);
        }
        catch
        {
            await stream.DisposeAsync();
            throw;
        }
    }

    public bool Delete(Guid ownerId, Guid id)
    {
        var path = FilePath(ownerId, id);
        var removedPath = Path.ChangeExtension(path, ".deleted");
        try
        {
            File.Move(path, removedPath);
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }

        File.Delete(removedPath);
        return true;
    }

    private string OwnerDirectory(Guid ownerId) => Path.Combine(_root, ownerId.ToString("N"));

    private string FilePath(Guid ownerId, Guid id) => Path.Combine(OwnerDirectory(ownerId), $"{id:N}.blob");

    private static StoredFile DescribeFile(Guid id, string name, long sizeBytes) =>
        new(id, name, $"/{id}/{name}", sizeBytes);
}
