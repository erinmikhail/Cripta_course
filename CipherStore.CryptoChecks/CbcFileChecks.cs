using CipherStore.Core;

internal static class CbcFileChecks
{
    private const int BlockSize = 16;

    public static async Task RunAsync(string algorithm, IBlockCipher cipher)
    {
        foreach (var size in new[] { 0, 1, 15, 16, 17, 30, 32, 33, 4099 })
        {
            var data = CreateData(size);
            var encrypted = await EncryptAsync(data, cipher);
            if (encrypted.Length != BlockSize * (2 + size / BlockSize))
            {
                throw new InvalidOperationException($"{algorithm}: incorrect encrypted length for {size} bytes.");
            }

            var decrypted = await DecryptAsync(encrypted, cipher);
            CheckBytes(decrypted, data, $"{algorithm}: round trip for {size} bytes");
        }

        var plaintext = CreateData(32);
        var first = await EncryptAsync(plaintext, cipher);
        var second = await EncryptAsync(plaintext, cipher);
        if (first.AsSpan(0, BlockSize).SequenceEqual(second.AsSpan(0, BlockSize)) ||
            first.AsSpan(BlockSize).SequenceEqual(second.AsSpan(BlockSize)))
        {
            throw new InvalidOperationException($"{algorithm}: repeated encryption did not produce different IVs and ciphertext.");
        }

        var expectedFirst = EncryptXorBlock(cipher, plaintext[..16], first[..16]);
        var expectedSecond = EncryptXorBlock(cipher, plaintext[16..], expectedFirst);
        var fullPadding = Enumerable.Repeat((byte)16, BlockSize).ToArray();
        var expectedLast = EncryptXorBlock(cipher, fullPadding, expectedSecond);
        CheckBytes(first[16..32], expectedFirst, $"{algorithm}: first CBC block");
        CheckBytes(first[32..48], expectedSecond, $"{algorithm}: second CBC block");
        CheckBytes(first[48..], expectedLast, $"{algorithm}: full PKCS#7 block");

        var fixedIv = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        var fixedFirst = EncryptXorBlock(cipher, plaintext[..16], fixedIv);
        var fixedSecond = EncryptXorBlock(cipher, plaintext[16..], fixedFirst);
        var fixedLast = EncryptXorBlock(cipher, fullPadding, fixedSecond);
        byte[] fixture = [.. fixedIv, .. fixedFirst, .. fixedSecond, .. fixedLast];
        CheckBytes(await DecryptAsync(fixture, cipher), plaintext, $"{algorithm}: fixed IV fixture");

        await ExpectInvalidDataAsync(() => DecryptAsync(first[..15], cipher), "truncated IV");
        await ExpectInvalidDataAsync(() => DecryptAsync(first[..16], cipher), "missing ciphertext");
        await ExpectInvalidDataAsync(() => DecryptAsync(first[..31], cipher), "partial first block");
        await ExpectInvalidDataAsync(() => DecryptAsync(first[..^1], cipher), "partial final block");

        var badLength = (byte[])first.Clone();
        badLength[47] ^= 1;
        await ExpectInvalidDataAsync(() => DecryptAsync(badLength, cipher), "invalid padding length");

        var badPadding = (byte[])first.Clone();
        badPadding[32] ^= 1;
        await ExpectInvalidDataAsync(() => DecryptAsync(badPadding, cipher), "mismatched padding bytes");

        await CheckFilesAsync(cipher, algorithm);
        Console.WriteLine($"{algorithm}: CBC file, short reads, chaining, IV and format checks passed.");
    }

    private static async Task<byte[]> EncryptAsync(byte[] data, IBlockCipher cipher)
    {
        using var input = new ShortReadStream(data);
        using var output = new MemoryStream();
        await CbcFileCipher.EncryptAsync(input, output, cipher);
        return output.ToArray();
    }

    private static async Task<byte[]> DecryptAsync(byte[] data, IBlockCipher cipher)
    {
        using var input = new ShortReadStream(data);
        using var output = new MemoryStream();
        await CbcFileCipher.DecryptAsync(input, output, cipher);
        return output.ToArray();
    }

    private static async Task CheckFilesAsync(IBlockCipher cipher, string algorithm)
    {
        var data = CreateData(128 * 1024 + 3);
        var directory = Directory.CreateTempSubdirectory("cipherstore-cbc-");
        var inputPath = Path.Combine(directory.FullName, "input.bin");
        var encryptedPath = Path.Combine(directory.FullName, "encrypted.bin");
        var outputPath = Path.Combine(directory.FullName, "output.bin");

        try
        {
            await File.WriteAllBytesAsync(inputPath, data);
            await using (var input = File.OpenRead(inputPath))
            await using (var encrypted = File.Create(encryptedPath))
            {
                await CbcFileCipher.EncryptAsync(input, encrypted, cipher);
            }
            await using (var encrypted = File.OpenRead(encryptedPath))
            await using (var output = File.Create(outputPath))
            {
                await CbcFileCipher.DecryptAsync(encrypted, output, cipher);
            }

            CheckBytes(await File.ReadAllBytesAsync(outputPath), data, $"{algorithm}: file round trip");
        }
        finally
        {
            File.Delete(inputPath);
            File.Delete(encryptedPath);
            File.Delete(outputPath);
            directory.Delete();
        }
    }

    private static byte[] EncryptXorBlock(IBlockCipher cipher, byte[] block, byte[] previous)
    {
        var mixed = block.Zip(previous, (left, right) => (byte)(left ^ right)).ToArray();
        var output = new byte[BlockSize];
        cipher.EncryptBlock(mixed, output);
        return output;
    }

    private static byte[] CreateData(int size) =>
        Enumerable.Range(0, size).Select(index => (byte)(index * 17 + 3)).ToArray();

    private static void CheckBytes(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected, string check)
    {
        if (!actual.SequenceEqual(expected))
        {
            throw new InvalidOperationException($"{check}: bytes differ.");
        }
    }

    private static async Task ExpectInvalidDataAsync(Func<Task> operation, string check)
    {
        try
        {
            await operation();
        }
        catch (InvalidDataException)
        {
            return;
        }

        throw new InvalidOperationException($"CBC accepted invalid input: {check}.");
    }

    private sealed class ShortReadStream(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 3)], cancellationToken);
    }
}
