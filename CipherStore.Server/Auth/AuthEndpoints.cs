using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

namespace CipherStore.Server.Auth;

internal static class AuthEndpoints
{
    public static void MapAuthEndpoints(this WebApplication app)
    {
        var auth = app.MapGroup("/auth");
        auth.MapPost("/register", RegisterAsync);
        auth.MapPost("/login", LoginAsync);
        auth.MapGet("/me", GetCurrentUser).RequireAuthorization();
    }

    private static async Task<IResult> RegisterAsync(
        Credentials credentials,
        UserStore store,
        IPasswordHasher<UserAccount> passwords,
        CancellationToken cancellationToken)
    {
        var login = ReadLogin(credentials.Login);
        var password = credentials.Password;
        if (login is null || !IsValidPassword(password))
        {
            return Results.BadRequest(new { error = "Use a login of 3 to 32 characters without spaces and a password of 8 to 128 characters." });
        }

        var account = new UserAccount(Guid.NewGuid(), login, string.Empty);
        account = account with { PasswordHash = passwords.HashPassword(account, password) };
        if (!await store.TryAddAsync(account, cancellationToken))
        {
            return Results.Conflict(new { error = "The login is already registered." });
        }

        return Results.StatusCode(StatusCodes.Status201Created);
    }

    private static async Task<IResult> LoginAsync(
        Credentials credentials,
        UserStore store,
        IPasswordHasher<UserAccount> passwords,
        SessionTokens tokens,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        var login = ReadLogin(credentials.Login);
        var password = credentials.Password;
        if (login is null || !IsValidPassword(password))
        {
            return Results.Unauthorized();
        }

        var account = await store.FindAsync(login, cancellationToken);
        if (account is null ||
            passwords.VerifyHashedPassword(account, account.PasswordHash, password) == PasswordVerificationResult.Failed)
        {
            return Results.Unauthorized();
        }

        context.Response.Headers.CacheControl = "no-store";
        return Results.Ok(tokens.Issue(account));
    }

    private static IResult GetCurrentUser(ClaimsPrincipal user) =>
        Results.Ok(new { id = user.FindFirstValue(ClaimTypes.NameIdentifier), login = user.Identity?.Name });

    private static string? ReadLogin(string? input)
    {
        var login = input?.Trim();
        return login is { Length: >= 3 and <= 32 } && !login.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            ? login
            : null;
    }

    private static bool IsValidPassword([NotNullWhen(true)] string? password) =>
        password is { Length: >= 8 and <= 128 };

    private sealed record Credentials(string? Login, string? Password);
}
