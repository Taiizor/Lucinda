# Lucinda.Storage.Browser

Keeps the sessions of [Lucinda](https://www.nuget.org/packages/Lucinda) in the IndexedDB of the browser, for Blazor WebAssembly and other .NET applications in the browser.
Such an application also needs `Lucinda.BouncyCastle`.

```csharp
using Lucinda;
using Lucinda.BouncyCastle;
using Lucinda.Storage.Browser;

static async Task<SecureMessaging> OpenAsync(byte[] storageKey)
{
    IndexedDbSessionStorage storage = await IndexedDbSessionStorage.OpenAsync("my-app");
    await storage.RequestPersistenceAsync();
    return await SecureMessaging.OpenAsync(new SecureMessagingOptions
    {
        CryptoProvider = BouncyCastleCryptoProvider.Instance,
        AsyncSessionStorage = storage,
        StorageKey = storageKey,
    });
}
```

- Lucinda encrypts the records with the storage key before they reach the database. The browser sample of Lucinda derives the key from a password.
- Only one tab can use the database. When a second one opens it, the methods of the first one fail with `CryptoErrorCode.StorageFailed`.
- A browser may delete the data when space runs out. `RequestPersistenceAsync` asks it not to.
- The package contains a small script. Blazor and the WebAssembly SDK serve it by themselves from `_content/Lucinda.Storage.Browser`.
