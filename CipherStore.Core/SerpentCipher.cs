using System.Buffers.Binary;
using System.Numerics;

namespace CipherStore.Core;

public sealed class SerpentCipher : IBlockCipher
{
    private const int BlockLength = 16;
    private const int RoundCount = 32;
    private const int WordsPerBlock = 4;
    private const int InitialKeyWords = 8;
    private const int SBoxSize = 16;
    private const int SBoxMask = 7;
    private const uint Phi = 0x9E3779B9;

    private static ReadOnlySpan<byte> SBoxes =>
    [
         3,  8, 15,  1, 10,  6,  5, 11, 14, 13,  4,  2,  7,  0,  9, 12,
        15, 12,  2,  7,  9,  0,  5, 10,  1, 11, 14,  8,  6, 13,  3,  4,
         8,  6,  7,  9,  3, 12, 10, 15, 13,  1, 14,  4,  0, 11,  5,  2,
         0, 15, 11,  8, 12,  9,  6,  3, 13,  1,  2,  4, 10,  7,  5, 14,
         1, 15,  8,  3, 12,  0, 11,  6,  2,  5,  4, 10,  9, 14,  7, 13,
        15,  5,  2, 11,  4, 10,  9, 12,  0,  3, 14,  8, 13,  6,  7,  1,
         7,  2, 12,  5,  8,  4,  6, 11, 14,  9,  1, 15, 13,  3, 10,  0,
         1, 13, 15,  0, 14,  8,  2, 11,  7,  4, 12, 10,  9,  3,  5,  6,
    ];

    private static readonly byte[] InverseSBoxes = BuildInverseSBoxes();
    private readonly BlockWords[] _roundKeys;

    public SerpentCipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Serpent keys must contain 16, 24 or 32 bytes.", nameof(key));
        }

        _roundKeys = ExpandKey(key);
    }

    public int BlockSize => BlockLength;

    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ValidateBlockSize(plaintext.Length, nameof(plaintext));
        ValidateBlockSize(ciphertext.Length, nameof(ciphertext));
        var state = ReadBlock(plaintext);

        for (var round = 0; round < RoundCount - 1; round++)
        {
            state = ApplySBox(Xor(state, _roundKeys[round]), SBoxes, round & SBoxMask);
            state = LinearTransform(state);
        }

        state = ApplySBox(Xor(state, _roundKeys[RoundCount - 1]), SBoxes, SBoxMask);
        WriteBlock(ciphertext, Xor(state, _roundKeys[RoundCount]));
    }

    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        ValidateBlockSize(ciphertext.Length, nameof(ciphertext));
        ValidateBlockSize(plaintext.Length, nameof(plaintext));
        var state = Xor(ReadBlock(ciphertext), _roundKeys[RoundCount]);
        state = Xor(ApplySBox(state, InverseSBoxes, SBoxMask), _roundKeys[RoundCount - 1]);

        for (var round = RoundCount - 2; round >= 0; round--)
        {
            state = InverseLinearTransform(state);
            state = Xor(ApplySBox(state, InverseSBoxes, round & SBoxMask), _roundKeys[round]);
        }

        WriteBlock(plaintext, state);
    }

    private static BlockWords[] ExpandKey(ReadOnlySpan<byte> key)
    {
        var roundKeys = new BlockWords[RoundCount + 1];
        Span<uint> prekeys = stackalloc uint[InitialKeyWords + roundKeys.Length * WordsPerBlock];
        prekeys[..InitialKeyWords].Clear();
        var keyWords = key.Length / sizeof(uint);

        for (var word = 0; word < keyWords; word++)
        {
            prekeys[word] = BinaryPrimitives.ReadUInt32LittleEndian(key[(word * sizeof(uint))..]);
        }
        if (keyWords < InitialKeyWords)
        {
            prekeys[keyWords] = 1;
        }

        for (var index = InitialKeyWords; index < prekeys.Length; index++)
        {
            var mixed = prekeys[index - 8] ^ prekeys[index - 5]
                ^ prekeys[index - 3] ^ prekeys[index - 1] ^ Phi ^ (uint)(index - InitialKeyWords);
            prekeys[index] = BitOperations.RotateLeft(mixed, 11);
        }

        for (var keyIndex = 0; keyIndex < roundKeys.Length; keyIndex++)
        {
            var offset = InitialKeyWords + keyIndex * WordsPerBlock;
            var words = new BlockWords(prekeys[offset], prekeys[offset + 1], prekeys[offset + 2], prekeys[offset + 3]);
            roundKeys[keyIndex] = ApplySBox(words, SBoxes, (3 - keyIndex) & SBoxMask);
        }

        return roundKeys;
    }

    private static BlockWords ApplySBox(BlockWords input, ReadOnlySpan<byte> tables, int boxIndex)
    {
        var box = tables.Slice(boxIndex * SBoxSize, SBoxSize);
        uint x0 = 0, x1 = 0, x2 = 0, x3 = 0;
        for (var bit = 0; bit < 32; bit++)
        {
            var column = ((input.X0 >> bit) & 1u)
                | (((input.X1 >> bit) & 1u) << 1)
                | (((input.X2 >> bit) & 1u) << 2)
                | (((input.X3 >> bit) & 1u) << 3);
            var substituted = (uint)box[(int)column];
            x0 |= (substituted & 1u) << bit;
            x1 |= ((substituted >> 1) & 1u) << bit;
            x2 |= ((substituted >> 2) & 1u) << bit;
            x3 |= ((substituted >> 3) & 1u) << bit;
        }

        return new BlockWords(x0, x1, x2, x3);
    }

    private static byte[] BuildInverseSBoxes()
    {
        var boxes = SBoxes;
        var inverse = new byte[boxes.Length];
        for (var offset = 0; offset < boxes.Length; offset += SBoxSize)
        {
            for (var entry = 0; entry < SBoxSize; entry++)
            {
                inverse[offset + boxes[offset + entry]] = (byte)entry;
            }
        }

        return inverse;
    }

    private static BlockWords LinearTransform(BlockWords input)
    {
        var (x0, x1, x2, x3) = input;
        x0 = BitOperations.RotateLeft(x0, 13);
        x2 = BitOperations.RotateLeft(x2, 3);
        x1 ^= x0 ^ x2;
        x3 ^= x2 ^ (x0 << 3);
        x1 = BitOperations.RotateLeft(x1, 1);
        x3 = BitOperations.RotateLeft(x3, 7);
        x0 ^= x1 ^ x3;
        x2 ^= x3 ^ (x1 << 7);
        return new BlockWords(BitOperations.RotateLeft(x0, 5), x1, BitOperations.RotateLeft(x2, 22), x3);
    }

    private static BlockWords InverseLinearTransform(BlockWords input)
    {
        var (x0, x1, x2, x3) = input;
        x2 = BitOperations.RotateRight(x2, 22);
        x0 = BitOperations.RotateRight(x0, 5);
        x2 ^= x3 ^ (x1 << 7);
        x0 ^= x1 ^ x3;
        x3 = BitOperations.RotateRight(x3, 7);
        x1 = BitOperations.RotateRight(x1, 1);
        x3 ^= x2 ^ (x0 << 3);
        x1 ^= x0 ^ x2;
        return new BlockWords(BitOperations.RotateRight(x0, 13), x1, BitOperations.RotateRight(x2, 3), x3);
    }

    private static BlockWords ReadBlock(ReadOnlySpan<byte> input) => new(
        BinaryPrimitives.ReadUInt32LittleEndian(input),
        BinaryPrimitives.ReadUInt32LittleEndian(input[4..]),
        BinaryPrimitives.ReadUInt32LittleEndian(input[8..]),
        BinaryPrimitives.ReadUInt32LittleEndian(input[12..]));

    private static void WriteBlock(Span<byte> output, BlockWords state)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(output, state.X0);
        BinaryPrimitives.WriteUInt32LittleEndian(output[4..], state.X1);
        BinaryPrimitives.WriteUInt32LittleEndian(output[8..], state.X2);
        BinaryPrimitives.WriteUInt32LittleEndian(output[12..], state.X3);
    }

    private static BlockWords Xor(BlockWords left, BlockWords right) =>
        new(left.X0 ^ right.X0, left.X1 ^ right.X1, left.X2 ^ right.X2, left.X3 ^ right.X3);

    private static void ValidateBlockSize(int length, string parameterName)
    {
        if (length != BlockLength)
        {
            throw new ArgumentException("A Serpent block must contain exactly 16 bytes.", parameterName);
        }
    }

    private readonly record struct BlockWords(uint X0, uint X1, uint X2, uint X3);
}
