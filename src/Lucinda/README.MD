# Lucinda

[![NuGet](https://img.shields.io/nuget/v/Lucinda.svg)](https://www.nuget.org/packages/Lucinda/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/Taiizor/Lucinda/blob/develop/LICENSE)

End-to-end encryption (E2EE) for .NET with the published Signal protocols and post-quantum cryptography.

- **Conversations**: PQXDH and the Triple Ratchet with encrypted headers. Forward secrecy and post-compromise security, also against
  quantum computers. The server does not see who sent a message.
- **Groups**: sender keys with forward secrecy and hybrid signatures.
- **Files and single messages**: hybrid encryption and signatures with ML-KEM and ML-DSA.
- **Building blocks**: AES-GCM, AES-CBC with HMAC, RSA, ECDH, ECDSA, PBKDF2, HKDF.

> **Status:** Lucinda implements published protocols and is tested with published test vectors, but nobody has audited it independently.
> The Signal implementation has been audited and formally analyzed. Take this into account before you protect lives or large values with it.

Coming from version 1? Read the [migration guide](https://github.com/Taiizor/Lucinda/blob/develop/docs/MIGRATION-2.0.md). Version 2.0 cannot read data of version 1.

## Installation

```bash
dotnet add package Lucinda
```

ML-KEM and ML-DSA come from .NET where it has them. On other platforms add the provider package:

```bash
dotnet add package Lucinda.BouncyCastle
```

| Platform | Conversations, groups, hybrid encryption | Building blocks |
|----------|------------------------------------------|-----------------|
| .NET 10 and later on Linux with OpenSSL 3.5 or later | Built in | Yes |
| .NET 10 and later on Windows with ML-KEM and ML-DSA in CNG | Built in | Yes |
| .NET 10 and later on macOS, iOS, Android, and on older systems | With `Lucinda.BouncyCastle` | Yes |
| .NET 6 to 9 | With `Lucinda.BouncyCastle` | Yes. On macOS AES-GCM needs .NET 8, or OpenSSL |
| Browser (WebAssembly) with .NET 8 and later | With `Lucinda.BouncyCastle` | PBKDF2, HKDF, and AES-CBC with the package |
| .NET Framework 4.8, .NET Standard 2.1 | No | AES, PBKDF2, HKDF |
| .NET Standard 2.0 | No | AES-CBC with HMAC, PBKDF2, HKDF |

`DotNetCryptoProvider.IsPostQuantumSupported` tells whether the current platform needs the provider package. Without it Lucinda throws an
exception; it never falls back to weaker algorithms by itself.

## Conversations

```csharp
using Lucinda;

using SecureMessaging alice = new();
using SecureMessaging bob = new();
alice.CreateIdentity();
bob.CreateIdentity();

// Bob hands out a bundle. He can be offline afterwards.
var bundle = bob.CreatePreKeyBundle().Value;

// Alice starts a session. Her first message contains everything that Bob needs.
alice.InitializeSession("bob", bundle);
byte[] message = alice.SendMessage("bob", "Hello Bob!").Value;

Console.WriteLine(bob.ReceiveMessage("alice", message).Value);
Console.WriteLine(alice.ReceiveMessage("bob", bob.SendMessage("alice", "Hello Alice!").Value).Value);
```

Messages may arrive late, twice, in any order, or not at all. A message that was changed or repeated is rejected and does no harm.

### Pre-keys on a server

A bundle works for one contact. A server can hand out bundles while the user is offline:

```csharp
using Lucinda;
using Lucinda.Protocol.Handshake;

using SecureMessaging bob = new();
bob.CreateIdentity();

// Bob uploads 100 one-time pre-keys.
byte[] upload = bob.CreatePreKeyPublication(100).Value.ToBytes();

// The server gives every contact another bundle. It adds later uploads with Merge.
PreKeyPublication publication = PreKeyPublication.FromBytes(upload).Value;
byte[] forAlice = publication.TakeBundle().ToBytes();
byte[] forCarol = publication.TakeBundle().ToBytes();

// Alice reads her bundle. The signatures are verified when the session starts.
PreKeyBundle bundle = PreKeyBundle.FromBytes(forAlice).Value;
```

### Is it really Bob?

A server could replace a bundle with its own. Both users see the same safety number only when nobody did:

```csharp
using Lucinda;

static void Compare(SecureMessaging alice, string numberThatBobReadsAloud)
{
    Console.WriteLine(alice.GetSafetyNumber("bob").Value);
    bool same = alice.VerifySafetyNumber("bob", numberThatBobReadsAloud).IsSuccess;
}
```

When a known peer shows up with another identity, calls fail with `CryptoErrorCode.IdentityChanged` until the application calls
`AcceptNewIdentity`.

Few people compare numbers. With key transparency the applications do it: the keys of all users are in a public log, Bob gets a proof that he sees the same key as
everybody else, and Alice notices when somebody publishes a key in her name. The package `Lucinda.KeyTransparency` implements the draft of the IETF for it.
It is a preview, and somebody has to run the log: its [README](https://github.com/Taiizor/Lucinda/blob/develop/src/Lucinda.KeyTransparency/README.md) says what it needs, and what it cannot do.

### Hiding the sender

No message shows who sent it, so a server can deliver it without knowing. The recipient finds the sender by trying the keys of the sessions. For the first
message of an unknown sender, a server that the recipient trusts can certify names in advance:

```csharp
using Lucinda;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;

// On the server, after Alice has signed in. The applications contain the public key of the server.
// She has created the claim with alice.ClaimName("alice"). It shows that she did not upload the public keys of somebody else.
static SenderCertificate Certify(PreKeyPublication uploadedByAlice, NameClaim claim, byte[] privateKeyOfTheServer)
{
    return new SenderCertificateIssuer().Issue("alice", uploadedByAlice, claim, privateKeyOfTheServer, TimeSpan.FromDays(1)).Value;
}

static void Receive(SecureMessaging bob, byte[] message, GroupSession bookClub)
{
    // Bob has set SenderCertificateKeys in his options, and Alice has set alice.SenderCertificate.
    SealedMessage received = bob.ReceiveSealed(message, id => id == bookClub.GroupId ? bookClub : null).Value;
    Console.WriteLine($"{received.PeerId} sent {received.Data.Length} bytes");
}
```

The [sample](https://github.com/Taiizor/Lucinda/tree/develop/samples/Lucinda.Samples.SealedSender) also shows how the server keeps out spam without knowing the senders.

### Several devices

`AccountMessaging` is for users with a phone, a laptop and a browser. Every device has keys of its own, and the key of the account signs the list of the devices. A
message goes to all devices of the contact, and a copy to the other own devices. There is one safety number per contact, whatever devices come and go.

```csharp
using Lucinda;

static void Link(AccountMessaging phone, AccountMessaging laptop)
{
    // The laptop shows the request as a QR code. The response may travel through the server.
    byte[] request = laptop.CreateLinkRequest().Value;
    byte[] response = phone.AddDevice(request).Value;
    laptop.CompleteLink(response);
}

static void Send(AccountMessaging phone, Action<AccountDevice, byte[]> transport)
{
    AccountSendResult result = phone.Send("bob", "Hello on all devices!"u8.ToArray()).Value;
    foreach (DeviceMessage message in result.Messages)
    {
        transport(message.Recipient, message.Message);
    }
}
```

The server stores the device lists and the pre-keys. It cannot add a device, and it cannot hide for long that one was removed, because the lists also travel in the messages. A removed device never comes
back, not even with the next list of another device that did not know about it.

- Before sending, get the lists of the contact and of the own account from the server, and pass them to `SetDevices`. Then call `GetDevicesWithoutSession`, and start the sessions that are missing. A device that
  has not answered for 30 days needs a new one, too.
- When `SetDevices` returns `true`, or a message says `DevicesChanged` or `OwnDevicesChanged`, call `UpdateGroup` for the groups. After a change of the own devices also upload `GetDeviceList`.
- The server should only replace a list with a newer one (`IsNewerThan`). When two devices have changed the list at the same time, both changes count, and
  one of them combines the lists as soon as it gets the other one with `SetDevices`.
- After the error `UnknownDevice`, get the lists again before the message is thrown away: the device can be new. When an unknown account writes, take its list from the server, not from the message.

Only give the key of the account (`canManageDevices`) to devices that you can protect well. When a device without it is stolen, `RemoveDevice` is enough. Whoever steals and unlocks a device **with** the
key can sign device lists like the user, so removing it does not help for long. The user then needs a new account, and contacts have to compare the safety number again.

When a contact registers, let it upload the result of `ClaimName` as well, and pass it to `SetDevices`. Then nobody can give the devices of somebody else as the own ones.
The [sample](https://github.com/Taiizor/Lucinda/tree/develop/samples/Lucinda.Samples.MultiDevice) shows everything together, including a stolen laptop.

### Backups

The key of the account, the contacts and the results of comparing safety numbers fit into an encrypted backup. The server may store it. A lost phone is replaced like this:

```csharp
using Lucinda;
using Lucinda.Protocol.Accounts;

static byte[] Backup(AccountMessaging phone, byte[] groups)
{
    // The user writes the text down, or keeps it in a password manager. Typing errors are noticed.
    using RecoveryKey key = RecoveryKey.Generate();
    Console.WriteLine(key.ToText());
    return phone.CreateBackup(key, groups).Value;
}

static byte[] Restore(AccountMessaging newPhone, byte[] backup, string typed, DeviceList fromServer, uint[] devicesThatTheUserStillHas)
{
    using RecoveryKey key = RecoveryKey.Parse(typed).Value;
    return newPhone.RestoreBackup(backup, key, fromServer, devicesThatTheUserStillHas).Value.ApplicationData;
}
```

The restored phone is a new device of the account, and the safety numbers stay the same. All devices that the user does not confirm are removed. Sessions and messages are not part of
the backup: an old session would use its keys again.

### Keeping sessions

```csharp
using Lucinda;
using Lucinda.KeyManagement;

static SecureMessaging Open(string directory, byte[] storageKey)
{
    // Everything is encrypted with the key before it is stored. Keep the key in the key store of the operating system.
    return new SecureMessaging(new SecureMessagingOptions
    {
        SessionStorage = new FileSessionStorage(directory),
        StorageKey = storageKey,
    });
}
```

These storages exist, and `ISessionStorage` and `IAsyncSessionStorage` are for your own ones:

| Storage | Package | For |
|---------|---------|-----|
| `FileSessionStorage` | `Lucinda` | One file per contact |
| `SqliteSessionStorage` | `Lucinda.Storage.Sqlite` | An SQLite database, for many contacts |
| `IndexedDbSessionStorage` | `Lucinda.Storage.Browser` | Applications in the browser |

Do not restore old copies of a storage, because keys would be used again. When a second instance opens the same storage, the first one stops working.

The key of a message is deleted before `ReceiveMessage` returns. To be sure that no message gets lost in a crash, or when a storage reports an error although it has written the change, let
`ReceiveData` store it first.
`ReceiveGroupKey` can do the same for a group.

```csharp
using Lucinda;

static bool Receive(SecureMessaging messaging, byte[] message, Action<byte[]> saveToDatabase)
{
    return messaging.ReceiveData("bob", message, saveToDatabase).IsSuccess;
}
```

### Without blocking

Every method that changes something also exists with the ending `Async`. With an `AsyncSessionStorage` these are the only ones, and `OpenAsync` takes the place of the
constructor. Operations run one after the other. Reading, for example `GetSafetyNumber`, never waits for the storage.

```csharp
using Lucinda;
using Lucinda.Storage.Sqlite;

static async Task<byte[]> SendAsync(string path, byte[] storageKey, CancellationToken cancellation)
{
    using SqliteSessionStorage storage = new(path);
    await using SecureMessaging messaging = await SecureMessaging.OpenAsync(new SecureMessagingOptions
    {
        AsyncSessionStorage = storage,
        StorageKey = storageKey,
    });
    return (await messaging.SendMessageAsync("bob", "Hello!", cancellation)).Value;
}
```

The package `Lucinda.Extensions.DependencyInjection` registers everything in a service collection. The instance is opened when it is needed for the first time:

```csharp
using Lucinda;
using Lucinda.Abstractions;
using Lucinda.Storage.Sqlite;
using Microsoft.Extensions.DependencyInjection;

static void Register(IServiceCollection services, string path, byte[] storageKey)
{
    services.AddSingleton<IAsyncSessionStorage>(new SqliteSessionStorage(path));
    services.AddLucinda((_, options) => options.StorageKey = storageKey);
}

static async Task<string> GreetAsync(LucindaInstance<SecureMessaging> lucinda, byte[] message)
{
    SecureMessaging messaging = await lucinda.GetAsync();
    return (await messaging.ReceiveMessageAsync("alice", message)).Value;
}
```

### On every platform

```csharp
using Lucinda;
using Lucinda.BouncyCastle;

using SecureMessaging messaging = new(new SecureMessagingOptions
{
    CryptoProvider = BouncyCastleCryptoProvider.Instance,
});
```

Messages are the same with every provider.

### In the browser

Blazor WebAssembly and other .NET applications in the browser use the same code with `BouncyCastleCryptoProvider`. A user in the browser can talk to users
on every other platform. On our test machine starting a session took about a tenth of a second there, and later messages some milliseconds.

- **Storage**: `IndexedDbSessionStorage` from the package `Lucinda.Storage.Browser` keeps sessions after a reload, see the
  [browser sample](https://github.com/Taiizor/Lucinda/tree/develop/samples/Lucinda.Samples.Browser). `FileSessionStorage` does not. Only one tab can use a storage.
- **Passwords**: PBKDF2 takes several seconds in WebAssembly and blocks the page. The sample uses the PBKDF2 of the browser, which gives the same key
  in a fraction of a second.
- **Trust**: the server that delivers the page also delivers the encryption code. It can replace the code at any time, and with it get at the keys.
  Encryption in the browser protects against everybody else, but not against this server.

## Groups

Every member encrypts a message once for all. The members send each other their sender keys through their conversations:

```csharp
using Lucinda;
using Lucinda.Protocol.SenderKeys;
using System.Text;

static void Talk(SecureMessaging alice, SecureMessaging bob)
{
    using GroupSession aliceGroup = new("book club", "alice");
    using GroupSession bobGroup = new("book club", "bob");
    aliceGroup.Initialize();
    bobGroup.Initialize();

    // Your application decides who belongs to the group. Keys from anybody else are rejected.
    aliceGroup.AddParticipant("bob");
    bobGroup.AddParticipant("alice");

    // The name of the peer has to be the participant ID.
    byte[] key = alice.SendGroupKey("bob", aliceGroup).Value;
    bob.ReceiveGroupKey("alice", key, bobGroup);

    byte[] message = aliceGroup.Encrypt(Encoding.UTF8.GetBytes("Hello group!")).Value;
    var received = bobGroup.Decrypt(message).Value;
    Console.WriteLine($"{received.SenderId}: {Encoding.UTF8.GetString(received.Data)}");
}
```

After `RemoveParticipant`, and when a key is a week old or was used for 1000 messages, `Encrypt` fails with
`CryptoErrorCode.RekeyRequired`. Call `ReKey` and send the new key to the remaining members.

## Files and single messages

```csharp
using Lucinda;

EndToEndEncryption e2ee = new();
using var bob = e2ee.GenerateKeyPair().Value;
using var alice = e2ee.GenerateSigningKeyPair().Value;
byte[] data = File.ReadAllBytes("report.pdf");

// Only Bob can read it.
byte[] encrypted = e2ee.EncryptData(data, bob.PublicKey).Value;
byte[] decrypted = e2ee.DecryptData(encrypted, bob.PrivateKey).Value;

// Only Bob can read it, and he knows that it is from Alice.
byte[] signed = e2ee.EncryptAndSign(data, bob.PublicKey, alice.PrivateKey).Value;
byte[] verified = e2ee.DecryptAndVerify(signed, bob.PrivateKey, alice.PublicKey).Value;
```

Files of any size are encrypted in chunks, with the same small amount of memory. To send one in a conversation, upload the encrypted file and send its key in a message:

```csharp
using Lucinda;

static async Task<byte[]> EncryptAsync(string path, string encryptedPath)
{
    byte[] key = StreamEncryption.GenerateKey();
    await new StreamEncryption().EncryptFileAsync(path, encryptedPath, key);
    return key;
}

static async Task<bool> DecryptAsync(string encryptedPath, string path, byte[] key)
{
    // The file only appears when it is authentic and complete.
    return (await new StreamEncryption().DecryptFileAsync(encryptedPath, path, key)).IsSuccess;
}
```

`EncryptStreamAsync` and `DecryptStreamAsync` of `EndToEndEncryption` do the same for a recipient with a public key. The [sample](https://github.com/Taiizor/Lucinda/tree/develop/samples/Lucinda.Samples.FilesAndBackup) sends a video and restores a backup.

There is no forward secrecy with `EndToEndEncryption`: whoever gets the private key can read all messages. Use `SecureMessaging` for conversations.

## Cipher suites

| Suite | Key agreement | Signatures | Use |
|-------|---------------|------------|-----|
| `P384MLKem1024` (default) | ECDH P-384 + ML-KEM-1024 | ECDSA P-384 + ML-DSA-87 | Highest level of every algorithm |
| `X25519MLKem768` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | Smaller and faster. Needs `Lucinda.BouncyCastle` |
| `ClassicalP384` | ECDH P-384 | ECDSA P-384 | No protection against quantum computers |

A hybrid suite is secure as long as one of its two algorithms is. The suite is part of every message and every key, and both sides need the
same one.

NIST deprecated elliptic curves below 384 bits in December 2026 and disallows them for new protection after 2027
([announcement](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)). They may still be one part of a hybrid. This is why the default
uses P-384, and why version 2.0 no longer uses P-256.

### Size and speed

A message with one character, and the time for a message in each direction with 1 KB each:

| Suite | First message | Later messages | Round trip |
|-------|---------------|----------------|------------|
| `P384MLKem1024` | 2333 bytes | 472 bytes | about 8 ms |
| `X25519MLKem768` | 1772 bytes | 408 bytes | about 1 ms |
| `ClassicalP384` | 637 bytes | 344 bytes | about 7 ms |

Post-quantum keys travel in small chunks, a new one every 28 round trips (33 with `X25519MLKem768`). All later messages have the same size, so nobody sees
when keys are exchanged.

The times are medians on one shared virtual server with .NET 11 and OpenSSL 3.5. Measure on your own hardware with
`dotnet run -c Release --project benchmarks/Lucinda.Benchmarks`.

## Building blocks

```csharp
using Lucinda.KeyDerivation;
using Lucinda.KeyExchange;
using Lucinda.Signatures;
using Lucinda.Symmetric;

byte[] data = "Sensitive data"u8.ToArray();

// AES-GCM. The associated data is authenticated, but not encrypted.
using AesGcmEncryption aes = new(256);
byte[] encrypted = aes.Encrypt(data, associatedData: "header"u8.ToArray()).Value;
byte[] decrypted = aes.Decrypt(encrypted, "header"u8.ToArray()).Value;

// A key from a password. Store the salt next to the encrypted data.
using Pbkdf2KeyDerivation pbkdf2 = new();
var (key, salt) = pbkdf2.DeriveKeyWithDefaults("correct horse battery staple").Value;

// ECDSA with P-384.
using EcdsaSignature signer = new();
byte[] signature = signer.Sign(data).Value;
bool valid = signer.Verify(data, signature).Value;

// ECDH with P-384.
using EcdhKeyExchange alice = new();
using EcdhKeyExchange bob = new();
byte[] shared = alice.DeriveKey(bob.GetPublicKey().Value, info: "chat"u8.ToArray()).Value;
```

`RsaEncryption`, `RsaSignature` and `RsaAesHybridEncryption` are there for other systems that need RSA. RSA offers no protection against quantum
computers.

## Errors

Methods return a `CryptoResult<T>` instead of throwing. Exceptions are only thrown for invalid options, missing algorithms and disposed objects.

```csharp
using Lucinda;
using Lucinda.Abstractions;

static string Read(SecureMessaging messaging, byte[] message)
{
    CryptoResult<string> result = messaging.ReceiveMessage("bob", message);
    if (result.IsSuccess)
    {
        return result.Value;
    }

    return result.ErrorCode switch
    {
        CryptoErrorCode.DuplicateMessage => "Received again, ignore it.",
        CryptoErrorCode.StorageFailed => "Receive it again when the storage works.",
        CryptoErrorCode.IdentityChanged => "Compare the safety number.",
        CryptoErrorCode.AuthenticationFailed => "Changed on the way, or not for us.",
        _ => result.Error,
    };
}
```

## What Lucinda does not do

- It hides the sender, but not the recipient, the time, the approximate size and the network addresses.
- It does not transfer earlier messages to a new device.
- It does not exchange messages with the Signal app.
- It does not limit how often somebody starts a session. Your server should, because each start costs the recipient some milliseconds.
- It cannot protect a device that an attacker controls. Clearing keys from memory is best effort in .NET.

## Documentation

- [Protocol](https://github.com/Taiizor/Lucinda/blob/develop/docs/PROTOCOL.md): formats, key derivations, and every difference from the Signal specifications
- [Migration to 2.0](https://github.com/Taiizor/Lucinda/blob/develop/docs/MIGRATION-2.0.md)
- [Samples](https://github.com/Taiizor/Lucinda/tree/develop/samples)
- [Security policy](https://github.com/Taiizor/Lucinda/blob/develop/.github/SECURITY.md)

## License

This project is licensed under the MIT License - see the [LICENSE](https://github.com/Taiizor/Lucinda/blob/develop/LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
