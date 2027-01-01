# Migration from version 1 to version 2.0

Version 2.0 replaces the messaging protocol, the formats and the defaults. **It cannot read anything that version 1 wrote**, except plain AES-GCM
data from .NET (Core), AES-CBC data without HMAC, and data of the RSA classes.

Please upgrade: `SecureMessaging`, `GroupSession` and `EndToEndEncryption` now follow the published protocols closely and protect against quantum computers.
That is not possible with the formats of version 1.

## Stored data

An application cannot load both versions at the same time, because the assemblies have the same name. Convert stored data in two steps:

1. Write a small program that uses `Lucinda` 1.0.9. It decrypts everything and writes the plaintext to a protected place, for example to a pipe
   or to a file on an encrypted volume.
2. Encrypt the plaintext with version 2.0 and new keys, and delete it.

Do this also for data that you could keep as it is. Data that was encrypted with RSA or P-256 can be recorded now and decrypted when quantum
computers are large enough.

Two cases need attention:

- **.NET Framework and .NET Standard**: version 1 used AES-CBC with HMAC under the name `AesGcmEncryption`, and SHA-1 in `Pbkdf2KeyDerivation` on
  .NET Framework and .NET Standard 2.0. Run step 1 on the same platform on which the data was written.
- **Passwords**: keys from `Pbkdf2KeyDerivation` with a password stay the same on .NET 6 and later. The overload with `inputKeyMaterial` and `info` gives
  other keys.

## Sessions

Sessions of version 1 end. All users need version 2.0, a new identity and new sessions.

| Version 1 | Version 2.0 |
|-----------|-------------|
| `GenerateIdentityKeyPair()` | `CreateIdentity()`, `ExportIdentity()`, `ImportIdentity()` |
| `GeneratePreKeyBundle()` and `GetPublicPreKeyBundle()` | `CreatePreKeyBundle()` once per contact, or `CreatePreKeyPublication()` for a server |
| `GetInitialMessageData()` and `CreateSessionFromInitialMessage()` | Not needed. `ReceiveMessage` creates the session from the first message |
| `HasSession(id).Value` | `HasSession(id)` |
| `ListActiveSessions()` | `ListPeers()` |
| Sessions were lost with the process | `SessionStorage` and `StorageKey` |
| No check of the identity | `GetSafetyNumber`, `VerifySafetyNumber`, `AcceptNewIdentity` |
| One device per user | `AccountMessaging` for users with several devices |
| Files had to fit into memory | `StreamEncryption`, and `EncryptStreamAsync` for a recipient |
| A lost device was a lost account | `AccountMessaging.CreateBackup` and `RestoreBackup` |
| The transport had to know the sender | `ReceiveSealed` finds the sender, `SenderCertificate` names a new one |

## Options

| Version 1 | Version 2.0 |
|-----------|-------------|
| `Curve`, `HashAlgorithm` | `Suite` |
| `EnableHeaderEncryption` (had no effect) | Headers are always encrypted |
| `Curve25519Provider`, `EdDSAProvider` (had no effect) | `CryptoProvider` with `Lucinda.BouncyCastle` |
| `MaxSkipMessageKeys` | `MaxSkippedMessages` and `MaxStoredMessageKeys` |
| `StoreSkippedMessageKeys`, `MaxChainLength` (had no effect) | Removed |
| `AutoDeleteUsedOneTimePreKeys` (had no effect) | Used one-time pre-keys are always deleted |
| `SessionExpirationTime` (had no effect) | `StaleSessionLifetime` |
| `SignedPreKeyRotationInterval` (had no effect) | Works, together with `SignedPreKeyRetention` |

## Groups

| Version 1 | Version 2.0 |
|-----------|-------------|
| `CreateDistributionMessage()` returned an object | Returns bytes. Prefer `SecureMessaging.SendGroupKey` and `ReceiveGroupKey` |
| `Encrypt` returned a `GroupMessage` | Returns bytes |
| `Decrypt` returned the data | Returns the data and the verified `SenderId`. Every message can be decrypted once |
| Whoever sent a key was a participant | Call `AddParticipant` first. Keys from others are rejected with `NotAMember` |
| `RemoveParticipant` changed nothing else | `Encrypt` fails until `ReKey()` was called |
| `ReKey()` returned the new key | Call `CreateDistributionMessage()` or `SendGroupKey` afterwards |

## Encryption without sessions

| Version 1 | Version 2.0 |
|-----------|-------------|
| `EndToEndEncryption` used RSA-2048 | Uses ECDH P-384 with ML-KEM-1024. Use `RsaAesHybridEncryption` when you need RSA |
| `EncryptAndSign` returned `SignedEncryptedData` | Returns bytes. The signature is inside the encryption, and names sender and recipient |
| `VerifyAndDecrypt(data, ...)` | `DecryptAndVerify(data, ...)` |
| `EndToEndEncryptionOptions.Secure()` and `Fast()` | `Suite` |
| `EndToEndEncryption` was disposable | It holds no keys and is not disposable |

## Building blocks

- `EcdhKeyExchange` and `EcdsaSignature` use P-384 by default instead of P-256. `RsaEncryption`, `RsaSignature` and `RsaAesHybridEncryption` use 3072 bits
  instead of 2048. Pass the curve or the size to keep the old one.
- `AesCbcEncryption` with HMAC derives separate keys and uses HMAC-SHA-512. Without HMAC it rejects associated data instead of ignoring it.
- `AesGcmEncryption` is AES-GCM on every platform. On .NET Standard 2.0 it fails with `CryptoErrorCode.AlgorithmUnavailable`.
- `HkdfKeyDerivation` rejects passwords, because it ignored the number of iterations. `Pbkdf2KeyDerivation` needs a salt.
- `KeyFormat.Pem` works. `Raw`, `EcParameters` and `Jwk`, which always failed, are gone.
- `CryptoResult<T>` has an `ErrorCode`.
- The exception classes that were never thrown are gone. So are `IDoubleRatchet`, `IKdfChain`, `IX3DHKeyAgreement`, `IHeaderEncryption` and `ISessionManager`.
  The classes behind the protocol are internal, because using them alone is easy to get wrong.
