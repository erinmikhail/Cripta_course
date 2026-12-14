using CipherStore.Core;

const string camelliaPlaintext = "0123456789ABCDEFFEDCBA9876543210";
const string nessieZeroPlaintext = "00000000000000000000000000000000";
const string nessiePatternPlaintext = "00112233445566778899AABBCCDDEEFF";

CheckCipher("Camellia", "RFC 3713", key => new CamelliaCipher(key),
[
    ("0123456789ABCDEFFEDCBA9876543210", camelliaPlaintext, "67673138549669730857065648EABE43"),
    ("0123456789ABCDEFFEDCBA98765432100011223344556677", camelliaPlaintext, "B4993401B3E996F84EE5CEE7D79B09B9"),
    ("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF", camelliaPlaintext, "9ACC237DFF16D76C20EF7C919E3A7509"),
]);

CheckCipher("Serpent", "NESSIE", key => new SerpentCipher(key),
[
    ("80000000000000000000000000000000", nessieZeroPlaintext, "264E5481EFF42A4606ABDA06C0BFDA3D"),
    ("000102030405060708090A0B0C0D0E0F", nessiePatternPlaintext, "563E2CF8740A27C164804560391E9B27"),
    ("800000000000000000000000000000000000000000000000", nessieZeroPlaintext, "9E274EAD9B737BB21EFCFCA548602689"),
    ("000102030405060708090A0B0C0D0E0F1011121314151617", nessiePatternPlaintext, "6AB816C82DE53B93005008AFA2246A02"),
    ("8000000000000000000000000000000000000000000000000000000000000000", nessieZeroPlaintext, "A223AA1288463C0E2BE38EBD825616C0"),
    ("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", nessiePatternPlaintext, "2868B7A2D28ECD5E4FDEFAC3C4330074"),
]);

await CbcFileChecks.RunAsync("Camellia", new CamelliaCipher(new byte[16]));
await CbcFileChecks.RunAsync("Serpent", new SerpentCipher(new byte[16]));

static void CheckCipher(
    string algorithm,
    string source,
    Func<byte[], IBlockCipher> create,
    (string Key, string Plaintext, string Ciphertext)[] vectors)
{
    foreach (var (keyHex, plaintextHex, ciphertextHex) in vectors)
    {
        var key = Convert.FromHexString(keyHex);
        var plaintext = Convert.FromHexString(plaintextHex);
        var ciphertext = Convert.FromHexString(ciphertextHex);
        var cipher = create(key);
        if (cipher.BlockSize != 16)
        {
            throw new InvalidOperationException($"{algorithm} must use 16-byte blocks.");
        }

        var output = new byte[cipher.BlockSize];
        var vector = $"{algorithm}-{key.Length * 8} {source} (key {keyHex})";
        cipher.EncryptBlock(plaintext, output);
        CheckBlock(output, ciphertext, $"{vector} encryption");
        cipher.DecryptBlock(ciphertext, output);
        CheckBlock(output, plaintext, $"{vector} decryption");

        plaintext.CopyTo(output, 0);
        cipher.EncryptBlock(output, output);
        CheckBlock(output, ciphertext, $"{vector} in-place encryption");
        cipher.DecryptBlock(output, output);
        CheckBlock(output, plaintext, $"{vector} in-place decryption");
        Console.WriteLine($"{vector}: passed in both directions.");
    }

    var instance = create(new byte[16]);
    var block = new byte[16];
    foreach (var length in new[] { 0, 15, 17, 23, 25, 31, 33 })
    {
        var buffer = new byte[length];
        ExpectArgumentException(() => create(buffer));
        ExpectArgumentException(() => instance.EncryptBlock(buffer, block));
        ExpectArgumentException(() => instance.EncryptBlock(block, buffer));
        ExpectArgumentException(() => instance.DecryptBlock(buffer, block));
        ExpectArgumentException(() => instance.DecryptBlock(block, buffer));
    }
    Console.WriteLine($"{algorithm}: invalid key and block sizes rejected.");
}

static void CheckBlock(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected, string operation)
{
    if (!actual.SequenceEqual(expected))
    {
        throw new InvalidOperationException($"{operation}: expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}.");
    }
}

static void ExpectArgumentException(Action operation)
{
    try
    {
        operation();
    }
    catch (ArgumentException)
    {
        return;
    }

    throw new InvalidOperationException("The operation accepted an invalid length.");
}
