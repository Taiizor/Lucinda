// <copyright file="StreamEncryption.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Providers;
using Lucinda.Utilities;

namespace Lucinda
{
    /// <summary>
    /// Encrypts files and other data of any size with a symmetric key. It needs the same small amount of memory for every size.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The data is encrypted in chunks of 64 KB. Each of them is bound to the key, its place and the end of the data, so chunks cannot be removed, repeated or
    /// exchanged, and an incomplete file is noticed.
    /// </para>
    /// <para>
    /// To send a file in a conversation, encrypt it with a key from <see cref="GenerateKey"/>, upload the result, and send the key in a message of
    /// <see cref="SecureMessaging"/>. For a recipient without a conversation there is <see cref="EndToEndEncryption.EncryptStreamAsync"/>.
    /// </para>
    /// <para>The class is thread-safe.</para>
    /// </remarks>
    /// <example>
    /// <code>
    /// StreamEncryption encryption = new();
    /// byte[] key = StreamEncryption.GenerateKey();
    /// await encryption.EncryptFileAsync("video.mp4", "video.encrypted", key);
    /// await encryption.DecryptFileAsync("video.encrypted", "copy.mp4", key);
    /// </code>
    /// </example>
    public sealed class StreamEncryption
    {
        /// <summary>The size of a key in bytes.</summary>
        public const int KeySize = Kdf.KeySize;

        internal const int ChunkSize = 64 * 1024;
        internal const int HeaderSize = 4 + SaltSize;
        private const byte StreamType = 34;
        private const int SaltSize = 32;
        private const string KeyLabel = "Lucinda-2.0/stream-key";
        private const string ChunkLabel = "Lucinda-2.0/stream";
        private readonly AuthenticatedCipher _cipher;

        /// <summary>Initializes a new instance of the <see cref="StreamEncryption"/> class.</summary>
        /// <param name="provider">The provider for AES. Only browsers need one, see the package Lucinda.BouncyCastle.</param>
        /// <exception cref="PlatformNotSupportedException">The platform has no AES, and the provider does not supply it.</exception>
        public StreamEncryption(ICryptoProvider? provider = null)
        {
            try
            {
                _cipher = SuiteContext.FindCipher(provider);
            }
            catch (ProtocolException ex)
            {
                throw new PlatformNotSupportedException(ex.Message);
            }
        }

        internal StreamEncryption(AuthenticatedCipher cipher)
        {
            _cipher = cipher;
        }

        /// <summary>Generates a key. Use a new one for every file that other people get.</summary>
        /// <returns>The key, which has <see cref="KeySize"/> bytes.</returns>
        public static byte[] GenerateKey()
        {
            return SecureRandom.GenerateBytes(KeySize);
        }

        /// <summary>Gets the size of the encrypted data, for example for an upload.</summary>
        /// <param name="size">The size of the data.</param>
        /// <returns>The size of the output of <see cref="EncryptAsync"/>.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The size is negative.</exception>
        public static long GetEncryptedSize(long size)
        {
            if (size < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(size), size, "The size cannot be negative.");
            }

            long fullChunks = size == 0 ? 0 : (size - 1) / ChunkSize;
            return checked(HeaderSize + (fullChunks * AuthenticatedCipher.EncryptedSize(ChunkSize)) + AuthenticatedCipher.EncryptedSize((int)(size - (fullChunks * ChunkSize))));
        }

        /// <summary>Encrypts everything that can be read from a stream.</summary>
        /// <param name="input">The data.</param>
        /// <param name="output">Receives the encrypted data.</param>
        /// <param name="key">A key from <see cref="GenerateKey"/>.</param>
        /// <param name="associatedData">Data that is not encrypted, but has to be the same for decryption.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The number of bytes that were read from <paramref name="input"/>.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<CryptoResult<long>> EncryptAsync(
            Stream input,
            Stream output,
            byte[] key,
            byte[]? associatedData = null,
            CancellationToken cancellationToken = default)
        {
            return Guarded.RunAsync(
                "Encrypting",
                () => Encrypt(Required(input, nameof(input)), Required(output, nameof(output)), RequireKey(key), associatedData ?? [], cancellationToken),
                cancellationToken).AsTask();
        }

        /// <summary>
        /// Decrypts a stream. Every chunk is authentic when it is written to <paramref name="output"/>, but only a successful result shows that none is missing at
        /// the end. Discard the output after a failure, or use <see cref="DecryptFileAsync"/>, which does that.
        /// </summary>
        /// <param name="input">The encrypted data. It has to end where the encrypted data ends.</param>
        /// <param name="output">Receives the data.</param>
        /// <param name="key">The key that was used for encryption.</param>
        /// <param name="associatedData">The associated data that was used for encryption.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The number of bytes that were written to <paramref name="output"/>.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<CryptoResult<long>> DecryptAsync(
            Stream input,
            Stream output,
            byte[] key,
            byte[]? associatedData = null,
            CancellationToken cancellationToken = default)
        {
            return Guarded.RunAsync(
                "Decrypting",
                () => Decrypt(Required(input, nameof(input)), Required(output, nameof(output)), RequireKey(key), associatedData ?? [], cancellationToken),
                cancellationToken).AsTask();
        }

        /// <summary>Encrypts a file. The output only appears, or replaces an existing file, when it is complete.</summary>
        /// <param name="inputPath">The path of the file.</param>
        /// <param name="outputPath">The path of the encrypted file.</param>
        /// <param name="key">A key from <see cref="GenerateKey"/>.</param>
        /// <param name="associatedData">Data that is not encrypted, but has to be the same for decryption.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The size of the file.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<CryptoResult<long>> EncryptFileAsync(
            string inputPath,
            string outputPath,
            byte[] key,
            byte[]? associatedData = null,
            CancellationToken cancellationToken = default)
        {
            return Guarded.RunAsync(
                "Encrypting",
                () =>
                {
                    RequireKey(key);
                    return WithFiles(inputPath, outputPath, (input, output) => Encrypt(input, output, key, associatedData ?? [], cancellationToken), cancellationToken);
                },
                cancellationToken).AsTask();
        }

        /// <summary>
        /// Decrypts a file. The output only appears, or replaces an existing file, when everything is authentic and complete. Until then a temporary file next to it, which ends with
        /// <c>.tmp</c>, contains the data. It stays there when the process is killed.
        /// </summary>
        /// <remarks>
        /// On Linux, macOS, Android and iOS, with .NET 7 or later, the output gets the rights of the file that it replaces, or else the ones of the encrypted file, and only the user of the process
        /// can read the temporary file.
        /// </remarks>
        /// <param name="inputPath">The path of the encrypted file.</param>
        /// <param name="outputPath">The path of the decrypted file.</param>
        /// <param name="key">The key that was used for encryption.</param>
        /// <param name="associatedData">The associated data that was used for encryption.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The size of the decrypted file.</returns>
        /// <exception cref="OperationCanceledException">The operation was cancelled.</exception>
        public Task<CryptoResult<long>> DecryptFileAsync(
            string inputPath,
            string outputPath,
            byte[] key,
            byte[]? associatedData = null,
            CancellationToken cancellationToken = default)
        {
            return Guarded.RunAsync(
                "Decrypting",
                () =>
                {
                    RequireKey(key);
                    return WithFiles(inputPath, outputPath, (input, output) => Decrypt(input, output, key, associatedData ?? [], cancellationToken), cancellationToken);
                },
                cancellationToken).AsTask();
        }

        internal async ValueTask<long> Encrypt(Stream input, Stream output, byte[] key, byte[] associatedData, CancellationToken cancellationToken)
        {
            byte[] header = CreateHeader();
            byte[] streamKey = DeriveKey(key, header);
            byte[] context = GetContext(header, associatedData);
            try
            {
                await output.WriteAsync(header, cancellationToken).ConfigureAwait(false);
                byte[] chunk = await ReadChunk(input, ChunkSize, cancellationToken).ConfigureAwait(false);
                long size = 0;
                for (long number = 0; ; number++)
                {
                    // Whether a chunk is the last one is only known when nothing follows.
                    byte[] next = chunk.Length < ChunkSize ? [] : await ReadChunk(input, ChunkSize, cancellationToken).ConfigureAwait(false);
                    bool isLast = next.Length == 0;
                    byte[] encrypted = _cipher.Encrypt(streamKey, ChunkLabel, chunk, ChunkData(context, number, isLast));
                    size += chunk.Length;
                    CryptoHelpers.SecureClear(chunk);
                    await output.WriteAsync(encrypted, cancellationToken).ConfigureAwait(false);
                    if (isLast)
                    {
                        await output.FlushAsync(cancellationToken).ConfigureAwait(false);
                        return size;
                    }

                    chunk = next;
                }
            }
            finally
            {
                CryptoHelpers.SecureClear(streamKey);
            }
        }

        internal async ValueTask<long> Decrypt(Stream input, Stream output, byte[] key, byte[] associatedData, CancellationToken cancellationToken)
        {
            byte[] header = await ReadChunk(input, HeaderSize, cancellationToken).ConfigureAwait(false);
            RequireHeader(header);
            byte[] streamKey = DeriveKey(key, header);
            byte[] context = GetContext(header, associatedData);
            int encryptedChunkSize = AuthenticatedCipher.EncryptedSize(ChunkSize);
            try
            {
                byte[] chunk = await ReadChunk(input, encryptedChunkSize, cancellationToken).ConfigureAwait(false);
                long size = 0;
                for (long number = 0; ; number++)
                {
                    byte[] next = chunk.Length < encryptedChunkSize ? [] : await ReadChunk(input, encryptedChunkSize, cancellationToken).ConfigureAwait(false);
                    bool isLast = next.Length == 0;
                    byte[] plaintext = _cipher.TryDecrypt(streamKey, ChunkLabel, chunk, ChunkData(context, number, isLast))
                        ?? throw new ProtocolException(
                            CryptoErrorCode.AuthenticationFailed,
                            number == 0 ? "The key is wrong, or the data was changed or is incomplete." : "The data was changed or is incomplete.");
                    size += plaintext.Length;
                    await output.WriteAsync(plaintext, cancellationToken).ConfigureAwait(false);
                    CryptoHelpers.SecureClear(plaintext);
                    if (isLast)
                    {
                        await output.FlushAsync(cancellationToken).ConfigureAwait(false);
                        return size;
                    }

                    chunk = next;
                }
            }
            finally
            {
                CryptoHelpers.SecureClear(streamKey);
            }
        }

        private static async ValueTask<long> WithFiles(
            string inputPath,
            string outputPath,
            Func<Stream, Stream, ValueTask<long>> action,
            CancellationToken cancellationToken)
        {
            Guarded.RequireText(inputPath, nameof(inputPath));
            string path = Path.GetFullPath(Guarded.RequireText(outputPath, nameof(outputPath)));
            string temporary = $"{path}.{Convert.ToHexString(SecureRandom.GenerateBytes(8))}.tmp";
            long size;
            try
            {
                FileStream input = new(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                await using (input.ConfigureAwait(false))
                {
                    FileStream output = DurableFile.CreatePrivate(temporary);
                    await using (output.ConfigureAwait(false))
                    {
                        size = await action(input, output).ConfigureAwait(false);
                        output.Flush(flushToDisk: true);
                    }
                }

                // Both files are closed here, so the output may even replace the input.
                cancellationToken.ThrowIfCancellationRequested();
                DurableFile.CopyRights(File.Exists(path) ? path : inputPath, temporary);
                DurableFile.Replace(temporary, path);
            }
            catch
            {
                File.Delete(temporary);
                throw;
            }

            return size;
        }

        /// <summary>Reads until the chunk is full or the stream ends.</summary>
        internal static async ValueTask<byte[]> ReadChunk(Stream stream, int size, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[size];
            int count = 0;
            while (count < size)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(count), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    byte[] shorter = buffer[..count];
                    CryptoHelpers.SecureClear(buffer);
                    return shorter;
                }

                count += read;
            }

            return buffer;
        }

        /// <summary>The suite is zero, because no algorithm of a suite is used.</summary>
        private static byte[] CreateHeader()
        {
            using WireWriter writer = new();
            return writer.Byte(SuiteContext.FormatVersion).UInt16(0).Byte(StreamType).Raw(SecureRandom.GenerateBytes(SaltSize)).ToArray();
        }

        private static void RequireHeader(byte[] header)
        {
            WireReader reader = new(header);
            if (SuiteContext.ReadSuite(reader) != 0 || reader.Byte() != StreamType || reader.Remaining != SaltSize)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not an encrypted stream.");
            }
        }

        private static byte[] DeriveKey(byte[] key, byte[] header)
        {
            return Kdf.Hkdf(key, header[^SaltSize..], KeyLabel, Kdf.KeySize);
        }

        private static byte[] GetContext(byte[] header, byte[] associatedData)
        {
            using WireWriter writer = new();
            return Kdf.Hash(writer.Vector(header).Vector(associatedData).ToArray());
        }

        private static byte[] ChunkData(byte[] context, long number, bool isLast)
        {
            using WireWriter writer = new();
            return writer.Raw(context).Int64(number).Bool(isLast).ToArray();
        }

        private static byte[] RequireKey(byte[] key)
        {
            return Guarded.IsKey(key, KeySize)
                ? key
                : throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The key needs {KeySize} bytes, which cannot all be zero.");
        }

        private static T Required<T>(T? value, string name)
            where T : class
        {
            return value ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is required.");
        }
    }
}
#endif
