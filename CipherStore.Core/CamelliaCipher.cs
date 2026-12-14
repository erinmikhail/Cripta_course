using System.Buffers.Binary;
using System.Numerics;

namespace CipherStore.Core;

public sealed class CamelliaCipher : IBlockCipher
{
    private const int BlockLength = 16;
    private const int HalfBlockLength = 8;
    private const int RoundsPerGroup = 6;
    private const ulong Sigma1 = 0xA09E667F3BCC908B;
    private const ulong Sigma2 = 0xB67AE8584CAA73B2;
    private const ulong Sigma3 = 0xC6EF372FE94F82BE;
    private const ulong Sigma4 = 0x54FF53A5F1D36F1C;
    private const ulong Sigma5 = 0x10E527FADE682D1D;
    private const ulong Sigma6 = 0xB05688C2B3E6C1FD;

    private readonly Subkeys _encryption;
    private readonly Subkeys _decryption;

    private static ReadOnlySpan<byte> SBox1 =>
    [
        112, 130,  44, 236, 179,  39, 192, 229, 228, 133,  87,  53, 234,  12, 174,  65,
         35, 239, 107, 147,  69,  25, 165,  33, 237,  14,  79,  78,  29, 101, 146, 189,
        134, 184, 175, 143, 124, 235,  31, 206,  62,  48, 220,  95,  94, 197,  11,  26,
        166, 225,  57, 202, 213,  71,  93,  61, 217,   1,  90, 214,  81,  86, 108,  77,
        139,  13, 154, 102, 251, 204, 176,  45, 116,  18,  43,  32, 240, 177, 132, 153,
        223,  76, 203, 194,  52, 126, 118,   5, 109, 183, 169,  49, 209,  23,   4, 215,
         20,  88,  58,  97, 222,  27,  17,  28,  50,  15, 156,  22,  83,  24, 242,  34,
        254,  68, 207, 178, 195, 181, 122, 145,  36,   8, 232, 168,  96, 252, 105,  80,
        170, 208, 160, 125, 161, 137,  98, 151,  84,  91,  30, 149, 224, 255, 100, 210,
         16, 196,   0,  72, 163, 247, 117, 219, 138,   3, 230, 218,   9,  63, 221, 148,
        135,  92, 131,   2, 205,  74, 144,  51, 115, 103, 246, 243, 157, 127, 191, 226,
         82, 155, 216,  38, 200,  55, 198,  59, 129, 150, 111,  75,  19, 190,  99,  46,
        233, 121, 167, 140, 159, 110, 188, 142,  41, 245, 249, 182,  47, 253, 180,  89,
        120, 152,   6, 106, 231,  70, 113, 186, 212,  37, 171,  66, 136, 162, 141, 250,
        114,   7, 185,  85, 248, 238, 172,  10,  54,  73,  42, 104,  60,  56, 241, 164,
         64,  40, 211, 123, 187, 201,  67, 193,  21, 227, 173, 244, 119, 199, 128, 158,
    ];

    public CamelliaCipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Camellia keys must contain 16, 24 or 32 bytes.", nameof(key));
        }

        _encryption = ExpandKey(key);
        var whitening = _encryption.Whitening;
        _decryption = new Subkeys(
            [whitening[2], whitening[3], whitening[0], whitening[1]],
            _encryption.Rounds.Reverse().ToArray(),
            _encryption.Layers.Reverse().ToArray());
    }

    public int BlockSize => BlockLength;

    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ValidateBlockSize(plaintext.Length, nameof(plaintext));
        ValidateBlockSize(ciphertext.Length, nameof(ciphertext));
        TransformBlock(plaintext, ciphertext, _encryption);
    }

    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        ValidateBlockSize(ciphertext.Length, nameof(ciphertext));
        ValidateBlockSize(plaintext.Length, nameof(plaintext));
        TransformBlock(ciphertext, plaintext, _decryption);
    }

    private static void ValidateBlockSize(int length, string parameterName)
    {
        if (length != BlockLength)
        {
            throw new ArgumentException("A Camellia block must contain exactly 16 bytes.", parameterName);
        }
    }

    private static void TransformBlock(ReadOnlySpan<byte> input, Span<byte> output, Subkeys subkeys)
    {
        var left = BinaryPrimitives.ReadUInt64BigEndian(input) ^ subkeys.Whitening[0];
        var right = BinaryPrimitives.ReadUInt64BigEndian(input[HalfBlockLength..]) ^ subkeys.Whitening[1];

        for (var groupStart = 0; groupStart < subkeys.Rounds.Length; groupStart += RoundsPerGroup)
        {
            if (groupStart > 0)
            {
                var layer = 2 * (groupStart / RoundsPerGroup - 1);
                left = Fl(left, subkeys.Layers[layer]);
                right = FlInverse(right, subkeys.Layers[layer + 1]);
            }

            for (var round = groupStart; round < groupStart + RoundsPerGroup; round += 2)
            {
                right ^= F(left, subkeys.Rounds[round]);
                left ^= F(right, subkeys.Rounds[round + 1]);
            }
        }

        BinaryPrimitives.WriteUInt64BigEndian(output, right ^ subkeys.Whitening[2]);
        BinaryPrimitives.WriteUInt64BigEndian(output[HalfBlockLength..], left ^ subkeys.Whitening[3]);
    }

    private static Subkeys ExpandKey(ReadOnlySpan<byte> key)
    {
        var kl = BinaryPrimitives.ReadUInt128BigEndian(key);
        var kr = key.Length switch
        {
            16 => UInt128.Zero,
            24 => Expand192BitKeyTail(BinaryPrimitives.ReadUInt64BigEndian(key[16..])),
            _ => BinaryPrimitives.ReadUInt128BigEndian(key[16..]),
        };

        var (left, right) = Halves(kl ^ kr);
        right ^= F(left, Sigma1);
        left ^= F(right, Sigma2);
        left ^= (ulong)(kl >> 64);
        right ^= (ulong)kl;
        right ^= F(left, Sigma3);
        left ^= F(right, Sigma4);
        var ka = new UInt128(left, right);

        if (key.Length == 16)
        {
            return ShortKeySubkeys(kl, ka);
        }

        (left, right) = Halves(ka ^ kr);
        right ^= F(left, Sigma5);
        left ^= F(right, Sigma6);
        return LongKeySubkeys(kl, kr, ka, new UInt128(left, right));
    }

    private static UInt128 Expand192BitKeyTail(ulong tail) => new(tail, ~tail);

    private static Subkeys ShortKeySubkeys(UInt128 kl, UInt128 ka)
    {
        var (kw1, kw2) = Halves(kl);
        var (kw3, kw4) = Halves(UInt128.RotateLeft(ka, 111));
        var (k1, k2) = Halves(ka);
        var (k3, k4) = Halves(UInt128.RotateLeft(kl, 15));
        var (k5, k6) = Halves(UInt128.RotateLeft(ka, 15));
        var (ke1, ke2) = Halves(UInt128.RotateLeft(ka, 30));
        var (k7, k8) = Halves(UInt128.RotateLeft(kl, 45));
        var (k9, _) = Halves(UInt128.RotateLeft(ka, 45));
        var (_, k10) = Halves(UInt128.RotateLeft(kl, 60));
        var (k11, k12) = Halves(UInt128.RotateLeft(ka, 60));
        var (ke3, ke4) = Halves(UInt128.RotateLeft(kl, 77));
        var (k13, k14) = Halves(UInt128.RotateLeft(kl, 94));
        var (k15, k16) = Halves(UInt128.RotateLeft(ka, 94));
        var (k17, k18) = Halves(UInt128.RotateLeft(kl, 111));

        return new Subkeys(
            [kw1, kw2, kw3, kw4],
            [k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k17, k18],
            [ke1, ke2, ke3, ke4]);
    }

    private static Subkeys LongKeySubkeys(UInt128 kl, UInt128 kr, UInt128 ka, UInt128 kb)
    {
        var (kw1, kw2) = Halves(kl);
        var (kw3, kw4) = Halves(UInt128.RotateLeft(kb, 111));
        var (k1, k2) = Halves(kb);
        var (k3, k4) = Halves(UInt128.RotateLeft(kr, 15));
        var (k5, k6) = Halves(UInt128.RotateLeft(ka, 15));
        var (ke1, ke2) = Halves(UInt128.RotateLeft(kr, 30));
        var (k7, k8) = Halves(UInt128.RotateLeft(kb, 30));
        var (k9, k10) = Halves(UInt128.RotateLeft(kl, 45));
        var (k11, k12) = Halves(UInt128.RotateLeft(ka, 45));
        var (ke3, ke4) = Halves(UInt128.RotateLeft(kl, 60));
        var (k13, k14) = Halves(UInt128.RotateLeft(kr, 60));
        var (k15, k16) = Halves(UInt128.RotateLeft(kb, 60));
        var (k17, k18) = Halves(UInt128.RotateLeft(kl, 77));
        var (ke5, ke6) = Halves(UInt128.RotateLeft(ka, 77));
        var (k19, k20) = Halves(UInt128.RotateLeft(kr, 94));
        var (k21, k22) = Halves(UInt128.RotateLeft(ka, 94));
        var (k23, k24) = Halves(UInt128.RotateLeft(kl, 111));

        return new Subkeys(
            [kw1, kw2, kw3, kw4],
            [k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12,
             k13, k14, k15, k16, k17, k18, k19, k20, k21, k22, k23, k24],
            [ke1, ke2, ke3, ke4, ke5, ke6]);
    }

    private static (ulong Left, ulong Right) Halves(UInt128 value) => ((ulong)(value >> 64), (ulong)value);

    private static ulong F(ulong input, ulong subkey)
    {
        var x = input ^ subkey;
        var box = SBox1;
        var t1 = box[(byte)(x >> 56)];
        var t2 = RotateByteLeft(box[(byte)(x >> 48)], 1);
        var t3 = RotateByteLeft(box[(byte)(x >> 40)], 7);
        var t4 = box[RotateByteLeft((byte)(x >> 32), 1)];
        var t5 = RotateByteLeft(box[(byte)(x >> 24)], 1);
        var t6 = RotateByteLeft(box[(byte)(x >> 16)], 7);
        var t7 = box[RotateByteLeft((byte)(x >> 8), 1)];
        var t8 = box[(byte)x];

        var y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
        var y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
        var y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
        var y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
        var y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
        var y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
        var y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
        var y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;
        return ((ulong)y1 << 56) | ((ulong)y2 << 48) | ((ulong)y3 << 40) | ((ulong)y4 << 32)
            | ((ulong)y5 << 24) | ((ulong)y6 << 16) | ((ulong)y7 << 8) | (byte)y8;
    }

    private static byte RotateByteLeft(byte value, int bits) => (byte)((value << bits) | (value >> (8 - bits)));

    private static ulong Fl(ulong input, ulong subkey)
    {
        var left = (uint)(input >> 32);
        var right = (uint)input;
        right ^= BitOperations.RotateLeft(left & (uint)(subkey >> 32), 1);
        left ^= right | (uint)subkey;
        return ((ulong)left << 32) | right;
    }

    private static ulong FlInverse(ulong input, ulong subkey)
    {
        var left = (uint)(input >> 32);
        var right = (uint)input;
        left ^= right | (uint)subkey;
        right ^= BitOperations.RotateLeft(left & (uint)(subkey >> 32), 1);
        return ((ulong)left << 32) | right;
    }

    private sealed record Subkeys(ulong[] Whitening, ulong[] Rounds, ulong[] Layers);
}
