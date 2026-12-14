using CipherStore.Server.Auth;
using CipherStore.Server.Files;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var dataDirectory = builder.Configuration["CipherStore:DataDirectory"]
    ?? Path.Combine(builder.Environment.ContentRootPath, ".cipherstore-data");
var tokenLifetimeSeconds = builder.Configuration.GetValue("CipherStore:TokenLifetimeSeconds", 3600);
ArgumentOutOfRangeException.ThrowIfNegativeOrZero(tokenLifetimeSeconds);

builder.Services.AddSingleton(new UserStore(dataDirectory));
builder.Services.AddSingleton(new UserFileStore(dataDirectory));
builder.Services.AddSingleton<IPasswordHasher<UserAccount>, PasswordHasher<UserAccount>>();
builder.Services.AddSingleton(new SessionTokens(TimeProvider.System, TimeSpan.FromSeconds(tokenLifetimeSeconds)));
builder.Services.AddAuthentication(SessionAuthenticationHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, SessionAuthenticationHandler>(SessionAuthenticationHandler.SchemeName, _ => { });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => TypedResults.Ok());
app.MapAuthEndpoints();
app.MapFileEndpoints();

app.Run();
