// <copyright file="EndToEndEncryption.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.KeyDerivation;
using Lucinda.Providers;
using Lucinda.Utilities;
using System.Text;

namespace Lucinda
{
    /// <summary>
    /// Encrypts single messages, files and other data for a recipient, without a session.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Encryption combines an ephemeral Diffie-Hellman key with a post-quantum key encapsulation. The recipient key is used for
    /// many messages, so there is no forward secrecy: whoever gets the private key can read all of them. Use
    /// <see cref="SecureMessaging"/> for conversations.
    /// </para>
    /// <para>The class is thread-safe.</para>
    /// </remarks>
    /// <example>
    /// <code>
    /// EndToEndEncryption e2ee = new();
    /// using AsymmetricKeyPair bob = e2ee.GenerateKeyPair().Value;
    /// byte[] encrypted = e2ee.EncryptMessage("Hello, Bob!", bob.PublicKey).Value;
    /// string text = e2ee.DecryptMessage(encrypted, bob.PrivateKey).Value;
    /// </code>
    /// </example>
    public sealed class EndToEndEncryption
    {
        private const byte EncryptionPublicKey = 16;
        private const byte EncryptionPrivateKey = 17;
        private const byte SigningPublicKey = 18;
        private const byte SigningPrivateKey = 19;
        private const byte EncryptedMessage = 32;
        private const byte SignedMessage = 33;
        private const byte StreamKeyMessage = 35;
        private const int MaxStreamKeySize = 8192;
        private const string DetachedPurpose = "detached-signature";
        private const string SignedMessagePurpose = "signed-encrypted-message";
        private readonly SuiteContext _suite;

        /// <summary>
        /// Initializes a new instance of the <see cref="EndToEndEncryption"/> class with default options.
        /// </summary>
        /// <exception cref="PlatformNotSupportedException">The platform has no ML-KEM or ML-DSA, and no provider is configured.</exception>
        public EndToEndEncryption()
            : this(new EndToEndEncryptionOptions())
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="EndToEndEncryption"/> class.
        /// </summary>
        /// <param name="options">The options.</param>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        public EndToEndEncryption(EndToEndEncryptionOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            try
            {
                _suite = SuiteContext.Create(options.Suite, options.CryptoProvider);
            }
            catch (ProtocolException ex)
            {
                throw new PlatformNotSupportedException(ex.Message);
            }
        }

        /// <summary>Gets the cipher suite of all keys and messages.</summary>
        public CipherSuite Suite => _suite.Id;

        /// <summary>Generates a key pair for receiving encrypted data.</summary>
        /// <returns>The key pair.</returns>
        public CryptoResult<AsymmetricKeyPair> GenerateKeyPair()
        {
            return Guarded.Run("Generating the key pair", () =>
            {
                using AsymmetricKeyPair agreement = _suite.Agreement.GenerateKeyPair();
                using AsymmetricKeyPair? kem = _suite.Kem?.GenerateKeyPair();
                byte[] publicKey = Tagged(EncryptionPublicKey, writer =>
                {
                    writer.Raw(agreement.PublicKey);
                    if (kem != null)
                    {
                        writer.Raw(kem.PublicKey);
                    }
                });
                byte[] privateKey = Tagged(EncryptionPrivateKey, writer => writer
                    .Vector(publicKey)
                    .Vector(agreement.PrivateKey)
                    .Optional(kem?.PrivateKey));
                return new AsymmetricKeyPair(publicKey, privateKey);
            });
        }

        /// <summary>Generates a key pair for signing.</summary>
        /// <returns>The key pair.</returns>
        public CryptoResult<AsymmetricKeyPair> GenerateSigningKeyPair()
        {
            return Guarded.Run("Generating the signing key pair", () =>
            {
                using AsymmetricKeyPair pair = _suite.Signer.GenerateKeyPair();
                byte[] publicKey = Tagged(SigningPublicKey, writer => writer.Raw(pair.PublicKey));
                byte[] privateKey = Tagged(SigningPrivateKey, writer => writer.Vector(publicKey).Vector(pair.PrivateKey));
                return new AsymmetricKeyPair(publicKey, privateKey);
            });
        }

        /// <summary>Encrypts a text for a recipient.</summary>
        /// <param name="message">The text.</param>
        /// <param name="recipientPublicKey">The public key from <see cref="GenerateKeyPair"/>.</param>
        /// <returns>The encrypted message.</returns>
        public CryptoResult<byte[]> EncryptMessage(string message, byte[] recipientPublicKey)
        {
            return message == null
                ? CryptoResult<byte[]>.Failure("The message cannot be null.", CryptoErrorCode.InvalidArgument)
                : EncryptData(Encoding.UTF8.GetBytes(message), recipientPublicKey);
        }

        /// <summary>Decrypts a text.</summary>
        /// <param name="encryptedData">The encrypted message.</param>
        /// <param name="recipientPrivateKey">The private key from <see cref="GenerateKeyPair"/>.</param>
        /// <returns>The text.</returns>
        public CryptoResult<string> DecryptMessage(byte[] encryptedData, byte[] recipientPrivateKey)
        {
            CryptoResult<byte[]> result = DecryptData(encryptedData, recipientPrivateKey);
            return result.IsSuccess
                ? CryptoResult<string>.Success(Encoding.UTF8.GetString(result.Value))
                : CryptoResult<string>.Failure(result.Error, result.ErrorCode);
        }

        /// <summary>
        /// Encrypts data for a recipient. The recipient learns nothing about the sender; use <see cref="EncryptAndSign"/> to prove
        /// who sent the data.
        /// </summary>
        /// <param name="data">The data.</param>
        /// <param name="recipientPublicKey">The public key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="associatedData">Data that is not encrypted, but has to be the same for decryption.</param>
        /// <returns>The encrypted data.</returns>
        public CryptoResult<byte[]> EncryptData(byte[] data, byte[] recipientPublicKey, byte[]? associatedData = null)
        {
            return Guarded.Run("Encrypting", () => Seal(
                EncryptedMessage,
                Required(data, nameof(data)),
                Required(recipientPublicKey, nameof(recipientPublicKey)),
                associatedData ?? []));
        }

        /// <summary>Decrypts data.</summary>
        /// <param name="encryptedData">The encrypted data.</param>
        /// <param name="recipientPrivateKey">The private key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="associatedData">The associated data that was used for encryption.</param>
        /// <returns>The data.</returns>
        public CryptoResult<byte[]> DecryptData(byte[] encryptedData, byte[] recipientPrivateKey, byte[]? associatedData = null)
        {
            return Guarded.Run("Decrypting", () => Open(
                EncryptedMessage,
                Required(encryptedData, nameof(encryptedData)),
                Required(recipientPrivateKey, nameof(recipientPrivateKey)),
                associatedData ?? [],
                out _));
        }

        /// <summary>Signs data with every signature algorithm of the suite.</summary>
        /// <param name="data">The data.</param>
        /// <param name="signingPrivateKey">The private key from <see cref="GenerateSigningKeyPair"/>.</param>
        /// <returns>The signature.</returns>
        public CryptoResult<byte[]> SignData(byte[] data, byte[] signingPrivateKey)
        {
            return Guarded.Run("Signing", () =>
            {
                Required(data, nameof(data));
                (byte[] publicKey, byte[] privateKey) = ReadSigningPrivateKey(signingPrivateKey);
                byte[] signature = _suite.Signer.Sign(privateKey, DetachedPurpose, BindToSigner(publicKey, data));
                CryptoHelpers.SecureClear(privateKey);
                return signature;
            });
        }

        /// <summary>Verifies a signature. It is valid only when the signatures of all algorithms are.</summary>
        /// <param name="data">The data.</param>
        /// <param name="signature">The signature.</param>
        /// <param name="signingPublicKey">The public key from <see cref="GenerateSigningKeyPair"/>.</param>
        /// <returns><c>true</c> when the signature is valid, <c>false</c> when it is not, or a failure when the key cannot be used.</returns>
        public CryptoResult<bool> VerifySignature(byte[] data, byte[] signature, byte[] signingPublicKey)
        {
            return Guarded.Run("Verifying", () =>
            {
                Required(data, nameof(data));
                Required(signature, nameof(signature));
                byte[] key = ReadSigningPublicKey(signingPublicKey);
                return _suite.Signer.Verify(key, DetachedPurpose, BindToSigner(signingPublicKey, data), signature);
            });
        }

        /// <summary>
        /// Signs data and encrypts it together with the signature. The signature names the sender and the recipient, so nobody
        /// can remove it, replace it, or forward the data to somebody else as if it was meant for them.
        /// </summary>
        /// <param name="data">The data.</param>
        /// <param name="recipientPublicKey">The public key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="senderSigningPrivateKey">The private key from <see cref="GenerateSigningKeyPair"/>.</param>
        /// <param name="associatedData">Data that is not encrypted, but has to be the same for decryption.</param>
        /// <returns>The encrypted message.</returns>
        public CryptoResult<byte[]> EncryptAndSign(byte[] data, byte[] recipientPublicKey, byte[] senderSigningPrivateKey, byte[]? associatedData = null)
        {
            return Guarded.Run("Encrypting", () =>
            {
                Required(data, nameof(data));
                Required(recipientPublicKey, nameof(recipientPublicKey));
                (byte[] publicKey, byte[] privateKey) = ReadSigningPrivateKey(senderSigningPrivateKey);
                byte[] signature = _suite.Signer.Sign(
                    privateKey,
                    SignedMessagePurpose,
                    SignedMessageData(publicKey, recipientPublicKey, associatedData ?? [], data));
                CryptoHelpers.SecureClear(privateKey);

                using WireWriter content = new();
                byte[] plaintext = content.Raw(signature).Raw(data).ToArray();
                byte[] message = Seal(SignedMessage, plaintext, recipientPublicKey, associatedData ?? []);
                CryptoHelpers.SecureClear(plaintext);
                return message;
            });
        }

        /// <summary>Decrypts data and verifies who signed it.</summary>
        /// <param name="encryptedData">The message from <see cref="EncryptAndSign"/>.</param>
        /// <param name="recipientPrivateKey">The private key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="senderSigningPublicKey">The public signing key of the expected sender.</param>
        /// <param name="associatedData">The associated data that was used for encryption.</param>
        /// <returns>The data, or a failure when it was not signed by the expected sender for this recipient.</returns>
        public CryptoResult<byte[]> DecryptAndVerify(byte[] encryptedData, byte[] recipientPrivateKey, byte[] senderSigningPublicKey, byte[]? associatedData = null)
        {
            return Guarded.Run("Decrypting", () =>
            {
                byte[] signingKey = ReadSigningPublicKey(senderSigningPublicKey);
                byte[] content = Open(
                    SignedMessage,
                    Required(encryptedData, nameof(encryptedData)),
                    Required(recipientPrivateKey, nameof(recipientPrivateKey)),
                    associatedData ?? [],
                    out byte[] recipientPublicKey);
                WireReader reader = new(content);
                byte[] signature = reader.Raw(_suite.Signer.SignatureSize);
                byte[] data = reader.Rest();
                CryptoHelpers.SecureClear(content);
                return _suite.Signer.Verify(
                    signingKey,
                    SignedMessagePurpose,
                    SignedMessageData(senderSigningPublicKey, recipientPublicKey, associatedData ?? [], data),
                    signature)
                    ? data
                    : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The message was not signed by the expected sender.");
            });
        }

        /// <summary>
        /// Encrypts a file or other data of any size for a recipient, in the chunks of <see cref="StreamEncryption"/>. The recipient learns nothing about the sender.
        /// </summary>
        /// <param name="input">The data.</param>
        /// <param name="output">Receives the encrypted data.</param>
        /// <param name="recipientPublicKey">The public key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="associatedData">Data that is not encrypted, but has to be the same for decryption.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The number of bytes that were read from <paramref name="input"/>.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<CryptoResult<long>> EncryptStreamAsync(
            Stream input,
            Stream output,
            byte[] recipientPublicKey,
            byte[]? associatedData = null,
            CancellationToken cancellationToken = default)
        {
            return Guarded.RunAsync(
                "Encrypting",
                async () =>
                {
                    Required(input, nameof(input));
                    Required(output, nameof(output));
                    byte[] key = StreamEncryption.GenerateKey();
                    byte[] sealedKey = Seal(StreamKeyMessage, key, Required(recipientPublicKey, nameof(recipientPublicKey)), associatedData ?? []);
                    byte[] prefix = SerializeVector(sealedKey);
                    await output.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
                    long size = await new StreamEncryption(_suite.Cipher).Encrypt(input, output, key, sealedKey, cancellationToken).ConfigureAwait(false);
                    CryptoHelpers.SecureClear(key);
                    return size;
                },
                cancellationToken).AsTask();
        }

        /// <summary>
        /// Decrypts data from <see cref="EncryptStreamAsync"/>. Discard the output after a failure: what was written until then is authentic, but the rest is missing.
        /// </summary>
        /// <param name="input">The encrypted data. It has to end where the encrypted data ends.</param>
        /// <param name="output">Receives the data.</param>
        /// <param name="recipientPrivateKey">The private key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="associatedData">The associated data that was used for encryption.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The number of bytes that were written to <paramref name="output"/>.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<CryptoResult<long>> DecryptStreamAsync(
            Stream input,
            Stream output,
            byte[] recipientPrivateKey,
            byte[]? associatedData = null,
            CancellationToken cancellationToken = default)
        {
            return Guarded.RunAsync(
                "Decrypting",
                async () =>
                {
                    Required(input, nameof(input));
                    Required(output, nameof(output));
                    Required(recipientPrivateKey, nameof(recipientPrivateKey));
                    uint length = new WireReader(await StreamEncryption.ReadChunk(input, 4, cancellationToken).ConfigureAwait(false)).UInt32();
                    if (length > MaxStreamKeySize)
                    {
                        throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not an encrypted stream for a recipient.");
                    }

                    byte[] sealedKey = await StreamEncryption.ReadChunk(input, (int)length, cancellationToken).ConfigureAwait(false);
                    byte[] key = Open(StreamKeyMessage, sealedKey, recipientPrivateKey, associatedData ?? [], out _);
                    long size = await new StreamEncryption(_suite.Cipher).Decrypt(input, output, key, sealedKey, cancellationToken).ConfigureAwait(false);
                    CryptoHelpers.SecureClear(key);
                    return size;
                },
                cancellationToken).AsTask();
        }

        /// <summary>
        /// Derives a 32-byte key from a password with PBKDF2-HMAC-SHA-256 and 600,000 iterations.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt, or <c>null</c> to create a new one.</param>
        /// <returns>The key and the salt. Store the salt next to the encrypted data.</returns>
        public static CryptoResult<(byte[] Key, byte[] Salt)> DeriveKeyFromPassword(string password, byte[]? salt = null)
        {
            using Pbkdf2KeyDerivation pbkdf2 = new();
            return pbkdf2.DeriveKeyWithDefaults(password, salt);
        }

        private static T Required<T>(T? value, string name)
            where T : class
        {
            return value ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is required.");
        }

        private static byte[] SerializeVector(byte[] value)
        {
            using WireWriter writer = new();
            return writer.Vector(value).ToArray();
        }

        private static byte[] BindToSigner(byte[] signingPublicKey, byte[] data)
        {
            using WireWriter writer = new();
            return writer.Vector(signingPublicKey).Vector(data).ToArray();
        }

        private static byte[] SignedMessageData(byte[] signingPublicKey, byte[] recipientPublicKey, byte[] associatedData, byte[] data)
        {
            using WireWriter writer = new();
            return writer.Vector(signingPublicKey).Vector(recipientPublicKey).Vector(associatedData).Vector(data).ToArray();
        }

        private byte[] Tagged(byte type, Action<WireWriter> write)
        {
            using WireWriter writer = new();
            _suite.WriteHeader(writer);
            writer.Byte(type);
            write(writer);
            return writer.ToArray();
        }

        private WireReader ReadTagged(byte[] data, byte type, string description)
        {
            WireReader reader = new(data);
            _suite.ReadHeader(reader);
            return reader.Byte() == type
                ? reader
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, $"The data is not {description}.");
        }

        private byte[] ReadSigningPublicKey(byte[] key)
        {
            WireReader reader = ReadTagged(Required(key, "signingPublicKey"), SigningPublicKey, "a public signing key");
            byte[] result = reader.Raw(_suite.Signer.PublicKeySize);
            reader.End();
            return result;
        }

        private (byte[] PublicKey, byte[] PrivateKey) ReadSigningPrivateKey(byte[] key)
        {
            WireReader reader = ReadTagged(Required(key, "signingPrivateKey"), SigningPrivateKey, "a private signing key");
            (byte[] PublicKey, byte[] PrivateKey) result = (reader.Vector(), reader.Vector());
            reader.End();
            return result;
        }

        private byte[] Seal(byte type, byte[] plaintext, byte[] recipientPublicKey, byte[] associatedData)
        {
            WireReader reader = ReadTagged(recipientPublicKey, EncryptionPublicKey, "a public encryption key");
            byte[] agreementKey = reader.Raw(_suite.Agreement.PublicKeySize);
            byte[]? kemKey = _suite.Kem == null ? null : reader.Raw(_suite.Kem.EncapsulationKeySize);
            reader.End();

            using AsymmetricKeyPair ephemeral = _suite.Agreement.GenerateKeyPair();
            byte[] ephemeralPrivate = ephemeral.PrivateKey;
            byte[] agreementSecret = _suite.DiffieHellman(ephemeralPrivate, agreementKey);
            CryptoHelpers.SecureClear(ephemeralPrivate);
            byte[]? ciphertext = null;
            byte[]? kemSecret = null;
            _suite.Kem?.Encapsulate(kemKey!, out ciphertext, out kemSecret);

            byte[] header = Tagged(type, writer =>
            {
                writer.Raw(ephemeral.PublicKey);
                if (ciphertext != null)
                {
                    writer.Raw(ciphertext);
                }
            });
            byte[] key = DeriveKey(agreementSecret, kemSecret, header, recipientPublicKey);
            byte[] body = _suite.Cipher.Encrypt(key, _suite.Label("sealed-message"), plaintext, SealedAssociatedData(header, associatedData));
            CryptoHelpers.SecureClear(key);
            return CryptoHelpers.Concatenate(header, body);
        }

        private byte[] Open(byte type, byte[] message, byte[] recipientPrivateKey, byte[] associatedData, out byte[] recipientPublicKey)
        {
            WireReader keyReader = ReadTagged(recipientPrivateKey, EncryptionPrivateKey, "a private encryption key");
            recipientPublicKey = keyReader.Vector();
            byte[] agreementPrivate = keyReader.Vector();
            byte[]? kemPrivate = keyReader.Optional();
            keyReader.End();

            WireReader reader = ReadTagged(message, type, "a message of the expected type");
            byte[] ephemeralKey = reader.Raw(_suite.Agreement.PublicKeySize);
            byte[]? ciphertext = _suite.Kem == null ? null : reader.Raw(_suite.Kem.CiphertextSize);
            byte[] header = message[..reader.Position];

            byte[] agreementSecret = _suite.DiffieHellman(agreementPrivate, ephemeralKey);
            byte[]? kemSecret = _suite.Kem?.Decapsulate(
                kemPrivate ?? throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The private key is incomplete."),
                ciphertext!);
            CryptoHelpers.SecureClear(agreementPrivate);
            CryptoHelpers.SecureClear(kemPrivate);

            byte[] key = DeriveKey(agreementSecret, kemSecret, header, recipientPublicKey);
            try
            {
                return _suite.Cipher.Decrypt(key, _suite.Label("sealed-message"), reader.Rest(), SealedAssociatedData(header, associatedData));
            }
            finally
            {
                CryptoHelpers.SecureClear(key);
            }
        }

        private static byte[] SealedAssociatedData(byte[] header, byte[] associatedData)
        {
            using WireWriter writer = new();
            return writer.Vector(header).Vector(associatedData).ToArray();
        }

        private byte[] DeriveKey(byte[] agreementSecret, byte[]? kemSecret, byte[] header, byte[] recipientPublicKey)
        {
            // The header contains the ephemeral key and the ciphertext, so the key depends on the whole exchange.
            using WireWriter info = new();
            info.Text(_suite.Label("sealed-message-key")).Raw(Kdf.Hash(header)).Raw(Kdf.Hash(recipientPublicKey));
            byte[] input = CryptoHelpers.Concatenate(agreementSecret, kemSecret ?? []);
            byte[] key = Kdf.Hkdf(input, null, info.ToArray(), Kdf.KeySize);
            CryptoHelpers.SecureClear(input);
            CryptoHelpers.SecureClear(agreementSecret);
            CryptoHelpers.SecureClear(kemSecret);
            return key;
        }
    }
}
#endif
