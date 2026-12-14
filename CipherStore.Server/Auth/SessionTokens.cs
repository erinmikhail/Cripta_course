using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace CipherStore.Server.Auth;

internal sealed record IssuedToken(string AccessToken, DateTimeOffset ExpiresAt);
internal sealed record UserSession(Guid UserId, string Login, DateTimeOffset ExpiresAt);

internal sealed class SessionTokens(TimeProvider clock, TimeSpan lifetime)
{
    private const int TokenByteLength = 32;
    private const int EncodedTokenLength = 43;
    private readonly ConcurrentDictionary<string, UserSession> _sessions = new(StringComparer.Ordinal);

    public IssuedToken Issue(UserAccount account)
    {
        var now = clock.GetUtcNow();
        foreach (var (hash, existing) in _sessions)
        {
            if (existing.ExpiresAt <= now)
            {
                _sessions.TryRemove(hash, out _);
            }
        }

        var session = new UserSession(account.Id, account.Login, now.Add(lifetime));
        string token;
        do
        {
            token = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(TokenByteLength));
        } while (!_sessions.TryAdd(HashToken(token), session));

        return new IssuedToken(token, session.ExpiresAt);
    }

    public UserSession? Find(string token)
    {
        if (token.Length != EncodedTokenLength)
        {
            return null;
        }

        var hash = HashToken(token);
        if (!_sessions.TryGetValue(hash, out var session))
        {
            return null;
        }
        if (session.ExpiresAt <= clock.GetUtcNow())
        {
            _sessions.TryRemove(hash, out _);
            return null;
        }

        return session;
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
