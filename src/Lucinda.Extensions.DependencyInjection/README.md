# Lucinda.Extensions.DependencyInjection

Registers [Lucinda](https://www.nuget.org/packages/Lucinda) in the service collection of .NET MAUI, Blazor and other applications.

```csharp
using Lucinda;
using Lucinda.Abstractions;
using Lucinda.KeyManagement;
using Microsoft.Extensions.DependencyInjection;

static void Register(IServiceCollection services, string directory, byte[] storageKey)
{
    services.AddSingleton<ISessionStorage>(new FileSessionStorage(directory));
    services.AddLucinda((_, options) => options.StorageKey = storageKey);
}

internal sealed class Chat(LucindaInstance<SecureMessaging> lucinda)
{
    public async Task<byte[]> EncryptAsync(string contact, string text)
    {
        SecureMessaging messaging = await lucinda.GetAsync();
        return (await messaging.SendMessageAsync(contact, text)).Value;
    }
}
```

- `AddLucinda` registers `SecureMessaging`, and `AddLucindaAccounts` registers `AccountMessaging` for users with several devices. Both also register `EndToEndEncryption`.
- The instance is opened when `GetAsync` is called for the first time. It is disposed with the service provider.
- A registered `IAsyncSessionStorage` or `ISessionStorage` is used when the options have none.
- The instance belongs to one user, so this is for applications on the device of the user and not for servers.
