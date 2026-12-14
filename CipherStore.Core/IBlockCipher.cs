namespace CipherStore.Core;

public interface IBlockCipher
{
    int BlockSize { get; }

    void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext);

    void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext);
}
