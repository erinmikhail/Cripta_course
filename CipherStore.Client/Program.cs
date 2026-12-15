using System.Text;
using CipherStore.Client;

Console.InputEncoding = OperatingSystem.IsWindows() && !Console.IsInputRedirected
    ? Encoding.Unicode
    : Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;
var address = args switch
{
    [] => "http://127.0.0.1:5000",
    ["--server", var value] => value,
    _ => null
};

if (!Uri.TryCreate(address, UriKind.Absolute, out var server) ||
    server.Scheme is not ("http" or "https") || server.Host.Length == 0 ||
    server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0 ||
    server.AbsolutePath != "/")
{
    Console.Error.WriteLine("Использование: CipherStore.Client [--server http://127.0.0.1:5000]");
    return 1;
}

using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = server };
await new ConsoleClient(new ServerApi(http)).RunAsync();
return 0;
