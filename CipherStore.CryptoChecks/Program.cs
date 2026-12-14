using CipherStore.Core;

var plaintext = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
(string Key, string Ciphertext)[] vectors =
[
    ("0123456789ABCDEFFEDCBA9876543210", "67673138549669730857065648EABE43"),
    ("0123456789ABCDEFFEDCBA98765432100011223344556677", "B4993401B3E996F84EE5CEE7D79B09B9"),
    ("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF", "9ACC237DFF16D76C20EF7C919E3A7509"),
];

foreach (var (keyHex, ciphertextHex) in vectors)
{
    var key = Convert.FromHexString(keyHex);
    var ciphertext = Convert.FromHexString(ciphertextHex);
    IBlockCipher cipher = new CamelliaCipher(key);
    if (cipher.BlockSize != 16)
    {
        throw new InvalidOperationException("Camellia must use 16-byte blocks.");
    }

    var output = new byte[cipher.BlockSize];
    var keySize = key.Length * 8;
    cipher.EncryptBlock(plaintext, output);
    CheckBlock(output, ciphertext, $"Camellia-{keySize} encryption");
    cipher.DecryptBlock(ciphertext, output);
    CheckBlock(output, plaintext, $"Camellia-{keySize} decryption");

    plaintext.CopyTo(output, 0);
    cipher.EncryptBlock(output, output);
    CheckBlock(output, ciphertext, $"Camellia-{keySize} in-place encryption");
    cipher.DecryptBlock(output, output);
    CheckBlock(output, plaintext, $"Camellia-{keySize} in-place decryption");
    Console.WriteLine($"Camellia-{keySize}: RFC 3713 vector passed in both directions.");
}

var camellia = new CamelliaCipher(new byte[16]);
foreach (var length in new[] { 0, 15, 17, 23, 25, 31, 33 })
{
    var buffer = new byte[length];
    ExpectArgumentException(() => new CamelliaCipher(buffer));
    ExpectArgumentException(() => camellia.EncryptBlock(buffer, new byte[16]));
    ExpectArgumentException(() => camellia.EncryptBlock(new byte[16], buffer));
    ExpectArgumentException(() => camellia.DecryptBlock(buffer, new byte[16]));
    ExpectArgumentException(() => camellia.DecryptBlock(new byte[16], buffer));
}
Console.WriteLine("Camellia: invalid key and block sizes rejected.");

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
