using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CipherStore.Core;

namespace CipherStore.Client;

internal sealed class ConsoleClient(ServerApi api)
{
    public async Task RunAsync()
    {
        while (true)
        {
            Console.WriteLine(api.IsSignedIn
                ? "\n1. Список файлов  2. Загрузить  3. Скачать  4. Удалить  5. Выйти из аккаунта  0. Выход"
                : "\nCipherStore  1. Регистрация  2. Вход  0. Выход");
            try
            {
                var choice = Read("Команда: ").Trim();
                if (choice == "0") return;
                if (api.IsSignedIn) await HandleFileCommandAsync(choice);
                else await HandleAccountCommandAsync(choice);
            }
            catch (EndOfStreamException)
            {
                return;
            }
            catch (HttpRequestException error)
            {
                PrintHttpError(error);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Время ожидания операции истекло.");
            }
            catch (InvalidDataException)
            {
                Console.WriteLine("Не удалось расшифровать файл. Проверь алгоритм, ключ и содержимое.");
            }
            catch (JsonException)
            {
                Console.WriteLine("Сервер вернул данные в неожиданном формате.");
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                Console.WriteLine(error.Message);
            }
        }
    }

    private async Task HandleAccountCommandAsync(string choice)
    {
        if (choice is not ("1" or "2"))
        {
            Console.WriteLine("Неизвестная команда.");
            return;
        }

        var login = Read("Логин: ");
        var password = Read("Пароль: ", secret: true);
        if (choice == "1")
        {
            await api.RegisterAsync(login, password);
            Console.WriteLine("Учётная запись создана.");
        }
        else
        {
            await api.LoginAsync(login, password);
            Console.WriteLine("Вход выполнен.");
        }
    }

    private async Task HandleFileCommandAsync(string choice)
    {
        switch (choice)
        {
            case "1":
                PrintFiles(await api.ListAsync());
                break;
            case "2":
                await UploadAsync();
                break;
            case "3":
                await DownloadAsync();
                break;
            case "4":
                await DeleteAsync();
                break;
            case "5":
                api.SignOut();
                Console.WriteLine("Выход из аккаунта выполнен.");
                break;
            default:
                Console.WriteLine("Неизвестная команда.");
                break;
        }
    }

    private async Task UploadAsync()
    {
        var path = ReadPath("Путь к исходному файлу: ");
        if (!File.Exists(path))
        {
            Console.WriteLine("Исходный файл не найден.");
            return;
        }

        await FileTransfers.UploadAsync(api, path, ReadCipher());
        Console.WriteLine("Файл загружен.");
    }

    private async Task DownloadAsync()
    {
        var file = await ChooseFileAsync();
        if (file is null) return;

        var path = ReadPath("Куда сохранить файл: ");
        if (File.Exists(path) || Directory.Exists(path))
        {
            Console.WriteLine("Файл назначения уже существует.");
            return;
        }

        await FileTransfers.DownloadAsync(api, file.Id, path, ReadCipher());
        Console.WriteLine("Файл скачан и расшифрован.");
    }

    private async Task DeleteAsync()
    {
        var file = await ChooseFileAsync();
        if (file is null || Read($"Удалить {file.Name}? [д/н]: ").Trim().ToLowerInvariant() is not ("д" or "y")) return;

        await api.DeleteAsync(file.Id);
        Console.WriteLine("Файл удалён.");
    }

    private async Task<RemoteFile?> ChooseFileAsync()
    {
        var files = await api.ListAsync();
        PrintFiles(files);
        if (files.Length == 0) return null;

        var choice = Read("Номер файла (0 — назад): ").Trim();
        if (choice == "0") return null;
        if (int.TryParse(choice, out var index) && index >= 1 && index <= files.Length) return files[index - 1];

        Console.WriteLine("Нет файла с таким номером.");
        return null;
    }

    private static void PrintFiles(RemoteFile[] files)
    {
        if (files.Length == 0) Console.WriteLine("Список файлов пуст.");
        for (var index = 0; index < files.Length; index++)
        {
            Console.WriteLine($"{index + 1}. {files[index].Path} ({files[index].SizeBytes} байт)");
        }
    }

    private static IBlockCipher ReadCipher()
    {
        var choice = Read("Алгоритм (1 — Camellia, 2 — Serpent): ").Trim();
        if (choice is not ("1" or "2")) throw new ArgumentException("Выбери Camellia или Serpent.");
        var hex = Read("Ключ в hex: ", secret: true).Trim();
        if (hex.Length is not (32 or 48 or 64) || !hex.All(Uri.IsHexDigit))
        {
            throw new ArgumentException("Ключ должен содержать 32, 48 или 64 шестнадцатеричных символа.");
        }

        var key = Convert.FromHexString(hex);
        try { return choice == "1" ? new CamelliaCipher(key) : new SerpentCipher(key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static string ReadPath(string prompt)
    {
        var path = Read(prompt).Trim();
        return path.Length >= 2 && path[0] == '"' && path[^1] == '"' ? path[1..^1] : path;
    }

    private static string Read(string prompt, bool secret = false)
    {
        Console.Write(prompt);
        if (!secret || Console.IsInputRedirected) return Console.ReadLine() ?? throw new EndOfStreamException();

        var input = new StringBuilder();
        for (var key = Console.ReadKey(intercept: true); key.Key != ConsoleKey.Enter; key = Console.ReadKey(intercept: true))
        {
            if (key.Key == ConsoleKey.Backspace && input.Length > 0) input.Length--;
            else if (!char.IsControl(key.KeyChar)) input.Append(key.KeyChar);
        }
        Console.WriteLine();
        return input.ToString();
    }

    private void PrintHttpError(HttpRequestException error)
    {
        if (error.StatusCode == HttpStatusCode.Unauthorized && api.IsSignedIn)
        {
            api.SignOut();
            Console.WriteLine("Сессия истекла. Войди снова.");
            return;
        }

        Console.WriteLine(error.StatusCode switch
        {
            null => "Сервер недоступен.",
            HttpStatusCode.Unauthorized => "Неверный логин или пароль.",
            HttpStatusCode.Conflict => "Логин уже занят.",
            HttpStatusCode.BadRequest => "Сервер отклонил введённые данные.",
            HttpStatusCode.NotFound => "Файл на сервере не найден.",
            HttpStatusCode.RequestEntityTooLarge => "Файл превышает лимит сервера.",
            _ => $"Сервер вернул ошибку HTTP {(int)error.StatusCode.Value}."
        });
    }
}
