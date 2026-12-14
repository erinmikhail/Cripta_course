using System.Net.Http.Headers;
using System.Security.Claims;

namespace CipherStore.Server.Files;

internal static class FileEndpoints
{
    private const string BinaryContentType = "application/octet-stream";

    public static void MapFileEndpoints(this WebApplication app)
    {
        var files = app.MapGroup("/files").RequireAuthorization();
        files.MapPost("", UploadAsync);
        files.MapGet("", ListAsync);
        files.MapGet("/{id:guid}", DownloadAsync);
        files.MapDelete("/{id:guid}", Delete);
    }

    private static async Task<IResult> UploadAsync(
        string? name,
        HttpContext context,
        UserFileStore store,
        CancellationToken cancellationToken)
    {
        if (name is null || !IsValidFileName(name))
        {
            return Results.BadRequest(new { error = "Provide a valid file name without path separators." });
        }

        if (!MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var contentType) ||
            !string.Equals(contentType.MediaType, BinaryContentType, StringComparison.OrdinalIgnoreCase))
        {
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        }

        var file = await store.SaveAsync(OwnerId(context.User), name, context.Request.Body, cancellationToken);
        return file is null
            ? Results.BadRequest(new { error = "The upload is empty." })
            : Results.Created($"/files/{file.Id}", file);
    }

    private static async Task<IResult> ListAsync(
        ClaimsPrincipal user, UserFileStore store, CancellationToken cancellationToken) =>
        Results.Ok(await store.ListAsync(OwnerId(user), cancellationToken));

    private static async Task<IResult> DownloadAsync(
        Guid id, HttpContext context, UserFileStore store, CancellationToken cancellationToken)
    {
        var download = await store.OpenAsync(OwnerId(context.User), id, cancellationToken);
        if (download is null)
        {
            return Results.NotFound();
        }

        context.Response.RegisterForDisposeAsync(download.Content);
        context.Response.ContentLength = download.File.SizeBytes;
        return Results.Stream(
            output => download.Content.CopyToAsync(output, cancellationToken),
            BinaryContentType,
            download.File.Name);
    }

    private static IResult Delete(Guid id, ClaimsPrincipal user, UserFileStore store) =>
        store.Delete(OwnerId(user), id) ? Results.NoContent() : Results.NotFound();

    private static Guid OwnerId(ClaimsPrincipal user) => Guid.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!);

    private static bool IsValidFileName(string name) =>
        name.Length is > 0 and <= UserFileStore.MaximumNameLength &&
        !char.IsWhiteSpace(name[^1]) && name[^1] != '.' &&
        name.AsSpan().IndexOfAny("<>:\"/\\|?*") < 0 && !name.Any(char.IsControl);
}
