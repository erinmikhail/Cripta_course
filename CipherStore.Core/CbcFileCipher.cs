using System.Security.Cryptography;

namespace CipherStore.Core;

public static class CbcFileCipher
{
    private const int BlockSize = 16;

    public static async Task EncryptAsync(
        Stream input,
        Stream output,
        IBlockCipher cipher,
        CancellationToken cancellationToken = default)
    {
        ValidateArguments(input, output, cipher);
        cancellationToken.ThrowIfCancellationRequested();

        var previous = new byte[BlockSize];
        var block = new byte[BlockSize];
        RandomNumberGenerator.Fill(previous);
        await output.WriteAsync(previous, cancellationToken).ConfigureAwait(false);

        while (true)
        {
            var count = await ReadBlockAsync(input, block, cancellationToken).ConfigureAwait(false);
            if (count < BlockSize)
            {
                block.AsSpan(count).Fill((byte)(BlockSize - count));
            }

            XorBlock(block, previous);
            cipher.EncryptBlock(block, previous);
            await output.WriteAsync(previous, cancellationToken).ConfigureAwait(false);

            if (count < BlockSize)
            {
                return;
            }
        }
    }

    public static async Task DecryptAsync(
        Stream input,
        Stream output,
        IBlockCipher cipher,
        CancellationToken cancellationToken = default)
    {
        ValidateArguments(input, output, cipher);
        cancellationToken.ThrowIfCancellationRequested();

        var previous = new byte[BlockSize];
        var current = new byte[BlockSize];
        var plaintext = new byte[BlockSize];
        if (await ReadBlockAsync(input, previous, cancellationToken).ConfigureAwait(false) != BlockSize)
        {
            throw new InvalidDataException("The encrypted file does not contain a complete IV.");
        }

        if (await ReadBlockAsync(input, current, cancellationToken).ConfigureAwait(false) != BlockSize)
        {
            throw new InvalidDataException("The encrypted file does not contain a complete ciphertext block.");
        }

        while (true)
        {
            cipher.DecryptBlock(current, plaintext);
            XorBlock(plaintext, previous);

            var nextCount = await ReadBlockAsync(input, previous, cancellationToken).ConfigureAwait(false);
            if (nextCount == 0)
            {
                var length = GetUnpaddedLength(plaintext);
                await output.WriteAsync(plaintext.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
                return;
            }
            if (nextCount != BlockSize)
            {
                throw new InvalidDataException("The encrypted file ends with an incomplete ciphertext block.");
            }

            await output.WriteAsync(plaintext, cancellationToken).ConfigureAwait(false);
            (previous, current) = (current, previous);
        }
    }

    private static ValueTask<int> ReadBlockAsync(Stream input, Memory<byte> block, CancellationToken cancellationToken) =>
        input.ReadAtLeastAsync(block, BlockSize, throwOnEndOfStream: false, cancellationToken);

    private static void XorBlock(Span<byte> block, ReadOnlySpan<byte> previous)
    {
        for (var index = 0; index < BlockSize; index++)
        {
            block[index] ^= previous[index];
        }
    }

    private static int GetUnpaddedLength(ReadOnlySpan<byte> block)
    {
        var paddingLength = block[^1];
        if (paddingLength is 0 or > BlockSize)
        {
            throw new InvalidDataException("Invalid PKCS#7 padding.");
        }

        var length = BlockSize - paddingLength;
        foreach (var value in block[length..])
        {
            if (value != paddingLength)
            {
                throw new InvalidDataException("Invalid PKCS#7 padding.");
            }
        }

        return length;
    }

    private static void ValidateArguments(Stream input, Stream output, IBlockCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(cipher);

        if (!input.CanRead)
        {
            throw new ArgumentException("The input stream must be readable.", nameof(input));
        }
        if (!output.CanWrite || ReferenceEquals(input, output))
        {
            throw new ArgumentException("The output must be a separate writable stream.", nameof(output));
        }
        if (cipher.BlockSize != BlockSize)
        {
            throw new ArgumentException("The file format requires a 16-byte block cipher.", nameof(cipher));
        }
    }
}
