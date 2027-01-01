# Lucinda.Storage.Sqlite

Keeps the sessions of [Lucinda](https://www.nuget.org/packages/Lucinda) in an SQLite database.

```csharp
using Lucinda;
using Lucinda.Storage.Sqlite;

static async Task UseAsync(string path, byte[] storageKey)
{
    using SqliteSessionStorage storage = new(path);
    await using SecureMessaging messaging = await SecureMessaging.OpenAsync(new SecureMessagingOptions
    {
        AsyncSessionStorage = storage,
        StorageKey = storageKey,
    });
}
```

The same class works as `SessionStorage` with the synchronous methods.

- Lucinda encrypts the records with the storage key before they reach the database. Keep this key in the key store of the operating system.
- A change is on the disk before a method returns. This takes some milliseconds per message, and makes sure that no key is used twice after a power failure.
- The file belongs to one user on one device. Exclude it from backups: a restored old copy would use its keys again.
