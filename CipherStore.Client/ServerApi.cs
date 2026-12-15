using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace CipherStore.Client;

internal sealed record RemoteFile(Guid Id, string Name, string Path, long SizeBytes);

internal sealed class ServerApi(HttpClient http)
{
    private string? _token;

    public bool IsSignedIn => _token is not null;

    public void SignOut() => _token = null;

    public async Task RegisterAsync(string login, string password)
    {
        using var response = await SendAsync(HttpMethod.Post, "auth/register", JsonContent.Create(new { login, password }));
    }

    public async Task LoginAsync(string login, string password)
    {
        using var response = await SendAsync(HttpMethod.Post, "auth/login", JsonContent.Create(new { login, password }));
        var session = await response.Content.ReadFromJsonAsync<Session>();
        _token = session?.AccessToken is { Length: > 0 } token
            ? token
            : throw new JsonException("The response did not contain an access token.");
    }

    public async Task<RemoteFile[]> ListAsync()
    {
        using var response = await SendAsync(HttpMethod.Get, "files", authenticated: true);
        return await response.Content.ReadFromJsonAsync<RemoteFile[]>()
            ?? throw new JsonException("The response did not contain a file list.");
    }

    public async Task UploadAsync(string name, Stream content)
    {
        var body = new StreamContent(content);
        body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var response = await SendAsync(HttpMethod.Post, $"files?name={Uri.EscapeDataString(name)}", body, authenticated: true);
    }

    public Task<HttpResponseMessage> OpenDownloadAsync(Guid id, CancellationToken cancellationToken) =>
        SendAsync(HttpMethod.Get, $"files/{id}", authenticated: true,
            completion: HttpCompletionOption.ResponseHeadersRead, cancellationToken: cancellationToken);

    public async Task DeleteAsync(Guid id)
    {
        using var response = await SendAsync(HttpMethod.Delete, $"files/{id}", authenticated: true);
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string path, HttpContent? content = null, bool authenticated = false,
        HttpCompletionOption completion = HttpCompletionOption.ResponseContentRead,
        CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(method, path) { Content = content };
        if (authenticated)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        }

        var response = await http.SendAsync(request, completion, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            using (response)
            {
                response.EnsureSuccessStatusCode();
            }
        }
        return response;
    }

    private sealed record Session(string AccessToken);
}
