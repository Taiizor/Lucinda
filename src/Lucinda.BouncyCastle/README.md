# Lucinda.BouncyCastle

Supplies ML-KEM, ML-DSA, X25519 and Ed25519 to [Lucinda](https://www.nuget.org/packages/Lucinda) on platforms where .NET does not
have them. In the browser (WebAssembly, .NET 8 and later) it also supplies P-384 and AES. `DotNetCryptoProvider.IsPostQuantumSupported` tells whether
you need this package.

```csharp
using Lucinda;
using Lucinda.BouncyCastle;

SecureMessagingOptions options = new()
{
    CryptoProvider = BouncyCastleCryptoProvider.Instance,
};
using SecureMessaging messaging = new(options);
```

Keys and messages are the same with every provider, so a user with this package and a user without it can talk to each other.

The package also enables the smaller cipher suite, and offers the algorithms on their own:

```csharp
using Lucinda;
using Lucinda.BouncyCastle;
using Lucinda.Providers;

SecureMessagingOptions options = new()
{
    Suite = CipherSuite.X25519MLKem768,
    CryptoProvider = BouncyCastleCryptoProvider.Instance,
};

BouncyCastleCurve25519 x25519 = new();
BouncyCastleEd25519 ed25519 = new();
```
