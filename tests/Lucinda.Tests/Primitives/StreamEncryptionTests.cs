// <copyright file="StreamEncryptionTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#pragma warning disable xUnit1051 // These tests also run without the runner that has a cancellation token.
using Lucinda.Abstractions;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Primitives
{
    /// <summary>The encryption of files in chunks.</summary>
    public class StreamEncryptionTests
    {
        private const int Chunk = 65536;
        private const int EncryptedChunk = Chunk + 64;
        private const int Header = 36;
        private static readonly byte[] Key = [.. Enumerable.Range(0, 32).Select(i => (byte)(i + 1))];
        private static readonly StreamEncryption Encryption = new(TestSetup.Provider(TestSetup.Managed));

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(Chunk - 1)]
        [InlineData(Chunk)]
        [InlineData(Chunk + 1)]
        [InlineData(2 * Chunk)]
        [InlineData(200_000)]
        public async Task Data_SurvivesEncryptionInAnySize(int size)
        {
            byte[] data = Data(size);

            // The streams return as much as they like, as a network stream does.
            byte[] encrypted = await Encrypt(data, slow: true);
            Assert.Equal(StreamEncryption.GetEncryptedSize(size), encrypted.Length);
            (CryptoResult<long> result, byte[] decrypted) = await Decrypt(encrypted, slow: true);
            Assert.Equal(size, result.Ok());
            Assert.Equal(data, decrypted);
            Assert.NotEqual(encrypted, await Encrypt(data));
        }

        [Fact]
        public async Task ManipulatedData_IsRejected()
        {
            byte[] data = Data((3 * Chunk) + 100);
            byte[] encrypted = await Encrypt(data);
            byte[] other = await Encrypt(data);
            byte[] header = encrypted[..Header];
            byte[][] chunks = [.. Enumerable.Range(0, 4).Select(i => encrypted[(Header + (i * EncryptedChunk))..Math.Min(encrypted.Length, Header + ((i + 1) * EncryptedChunk))])];
            byte[] foreign = other[(Header + EncryptedChunk)..(Header + (2 * EncryptedChunk))];
            Dictionary<string, byte[][]> changes = new()
            {
                ["nothing"] = [],
                ["only the header"] = [header],
                ["the end is missing"] = [header, chunks[0], chunks[1], chunks[2]],
                ["only the first chunk"] = [header, chunks[0]],
                ["one byte is missing"] = [encrypted[..^1]],
                ["the start is missing"] = [header, chunks[1], chunks[2], chunks[3]],
                ["a chunk is missing"] = [header, chunks[0], chunks[2], chunks[3]],
                ["other order"] = [header, chunks[1], chunks[0], chunks[2], chunks[3]],
                ["a chunk twice"] = [header, chunks[0], chunks[1], chunks[1], chunks[2], chunks[3]],
                ["the end twice"] = [header, chunks[0], chunks[1], chunks[2], chunks[3], chunks[3]],
                ["one more byte"] = [encrypted, [0]],
                ["a chunk of another file"] = [header, chunks[0], foreign, chunks[2], chunks[3]],
                ["the header of another file"] = [other[..Header], chunks[0], chunks[1], chunks[2], chunks[3]],
            };
            foreach ((string name, byte[][] parts) in changes)
            {
                (CryptoResult<long> result, byte[] output) = await Decrypt([.. parts.SelectMany(part => part)]);
                Assert.True(result.IsFailure, name);

                // What was written until the error is the start of the real data.
                Assert.True(data.AsSpan(0, output.Length).SequenceEqual(output), name);
            }

            foreach (int position in new[] { 0, 2, 3, 4, Header - 1, Header, Header + 20, Header + EncryptedChunk - 1, encrypted.Length - 1 })
            {
                byte[] changed = [.. encrypted];
                changed[position] ^= 1;
                Assert.True((await Decrypt(changed)).Result.IsFailure, $"Byte {position}");
            }
        }

        [Fact]
        public async Task WrongKeyAndAssociatedData_AreRejected()
        {
            MemoryStream output = new();
            (await Encryption.EncryptAsync(new MemoryStream(Data(10)), output, Key, [1, 2])).Ok();
            byte[] encrypted = output.ToArray();
            (await Encryption.DecryptAsync(new MemoryStream(encrypted), new MemoryStream(), StreamEncryption.GenerateKey(), [1, 2])).Fails(CryptoErrorCode.AuthenticationFailed);
            (await Encryption.DecryptAsync(new MemoryStream(encrypted), new MemoryStream(), new byte[32], [1, 2])).Fails(CryptoErrorCode.InvalidArgument);
            (await Encryption.DecryptAsync(new MemoryStream(encrypted), new MemoryStream(), Key, [1, 3])).Fails(CryptoErrorCode.AuthenticationFailed);
            (await Encryption.DecryptAsync(new MemoryStream(encrypted), new MemoryStream(), Key)).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Equal(10, (await Encryption.DecryptAsync(new MemoryStream(encrypted), new MemoryStream(), Key, [1, 2])).Ok());
        }

        [Fact]
        public async Task WrongArguments_AreReported()
        {
            MemoryStream stream = new();
            (await Encryption.EncryptAsync(null!, stream, Key)).Fails(CryptoErrorCode.InvalidArgument);
            (await Encryption.EncryptAsync(stream, null!, Key)).Fails(CryptoErrorCode.InvalidArgument);
            (await Encryption.EncryptAsync(stream, stream, new byte[31])).Fails(CryptoErrorCode.InvalidArgument);
            (await Encryption.DecryptAsync(stream, stream, null!)).Fails(CryptoErrorCode.InvalidArgument);
            (await Encryption.DecryptFileAsync("missing", "x", new byte[3])).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Throws<ArgumentOutOfRangeException>(() => StreamEncryption.GetEncryptedSize(-1));
            Assert.Equal(StreamEncryption.KeySize, StreamEncryption.GenerateKey().Length);
            Assert.NotEqual(StreamEncryption.GenerateKey(), StreamEncryption.GenerateKey());
        }

        [Fact]
        public async Task Cancellation_EndsTheWork()
        {
            using CancellationTokenSource source = new();
            EndlessStream input = new(source, 10 * Chunk);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Encryption.EncryptAsync(input, Stream.Null, Key, null, source.Token));
            Assert.InRange(input.Count, 10 * Chunk, 13 * Chunk);
        }

        [Fact]
        public async Task Files_AppearOnlyWhenTheyAreComplete()
        {
            string directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"lucinda-{Guid.NewGuid():N}")).FullName;
            try
            {
                byte[] data = Data(150_000);
                string plain = Path.Combine(directory, "plain");
                string encrypted = Path.Combine(directory, "encrypted");
                string output = Path.Combine(directory, "output");
                await File.WriteAllBytesAsync(plain, data);
                Assert.Equal(data.Length, (await Encryption.EncryptFileAsync(plain, encrypted, Key)).Ok());
                Assert.Equal(data.Length, (await Encryption.DecryptFileAsync(encrypted, output, Key)).Ok());
                Assert.Equal(data, await File.ReadAllBytesAsync(output));

                // A failure keeps the file that was there, and leaves nothing behind.
                byte[] incomplete = (await File.ReadAllBytesAsync(encrypted))[..(Header + EncryptedChunk)];
                string damaged = Path.Combine(directory, "damaged");
                await File.WriteAllBytesAsync(damaged, incomplete);
                (await Encryption.DecryptFileAsync(damaged, output, Key)).Fails(CryptoErrorCode.AuthenticationFailed);
                Assert.Equal(data, await File.ReadAllBytesAsync(output));
                (await Encryption.DecryptFileAsync(damaged, Path.Combine(directory, "new"), Key)).Fails(CryptoErrorCode.AuthenticationFailed);
                Assert.True((await Encryption.EncryptFileAsync(Path.Combine(directory, "missing"), output, Key)).IsFailure);
                Assert.Equal(["damaged", "encrypted", "output", "plain"], Directory.GetFiles(directory).Select(path => Path.GetFileName(path)).OrderBy(name => name));

                // The output may replace the input.
                (await Encryption.EncryptFileAsync(plain, plain, Key)).Ok();
                Assert.NotEqual(data, await File.ReadAllBytesAsync(plain));
                (await Encryption.DecryptFileAsync(plain, plain, Key)).Ok();
                Assert.Equal(data, await File.ReadAllBytesAsync(plain));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        /// <summary>Other users of the computer must not be able to read a file only because it was encrypted and decrypted.</summary>
        [Fact]
        public async Task Files_KeepTheirRights()
        {
#if NET7_0_OR_GREATER
            if (OperatingSystem.IsWindows() || OperatingSystem.IsBrowser())
            {
                return;
            }

            const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            const UnixFileMode Shared = Private | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            string directory = Directory.CreateTempSubdirectory().FullName;
            try
            {
                string plain = Path.Combine(directory, "plain");
                string encrypted = Path.Combine(directory, "encrypted");
                string copy = Path.Combine(directory, "copy");
                File.WriteAllBytes(plain, Data(100));
                File.SetUnixFileMode(plain, Private);
                (await Encryption.EncryptFileAsync(plain, encrypted, Key)).Ok();
                Assert.Equal(Private, File.GetUnixFileMode(encrypted));
                (await Encryption.DecryptFileAsync(encrypted, copy, Key)).Ok();
                Assert.Equal(Private, File.GetUnixFileMode(copy));
                File.SetUnixFileMode(encrypted, Shared);
                (await Encryption.DecryptFileAsync(encrypted, plain, Key)).Ok();
                Assert.Equal(Private, File.GetUnixFileMode(plain));
                File.SetUnixFileMode(plain, Shared);
                (await Encryption.DecryptFileAsync(encrypted, plain, Key)).Ok();
                Assert.Equal(Shared, File.GetUnixFileMode(plain));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
#else
            await Task.CompletedTask;
#endif
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public async Task Recipient_CanDecryptWithThePrivateKey(CipherSuite suite, string provider)
        {
            EndToEndEncryption encryption = new(new EndToEndEncryptionOptions { Suite = suite, CryptoProvider = TestSetup.Provider(provider) });
            using AsymmetricKeyPair bob = encryption.GenerateKeyPair().Ok();
            using AsymmetricKeyPair mallory = encryption.GenerateKeyPair().Ok();
            byte[] data = Data(Chunk + 5);
            MemoryStream output = new();
            Assert.Equal(data.Length, (await encryption.EncryptStreamAsync(new MemoryStream(data), output, bob.PublicKey, [7])).Ok());
            byte[] encrypted = output.ToArray();
            MemoryStream decrypted = new();
            Assert.Equal(data.Length, (await encryption.DecryptStreamAsync(new SlowStream(encrypted), decrypted, bob.PrivateKey, [7])).Ok());
            Assert.Equal(data, decrypted.ToArray());

            (await encryption.DecryptStreamAsync(new MemoryStream(encrypted), Stream.Null, mallory.PrivateKey, [7])).Fails(CryptoErrorCode.AuthenticationFailed);
            (await encryption.DecryptStreamAsync(new MemoryStream(encrypted), Stream.Null, bob.PrivateKey)).Fails(CryptoErrorCode.AuthenticationFailed);
            (await encryption.DecryptStreamAsync(new MemoryStream(encrypted[..^70]), Stream.Null, bob.PrivateKey, [7])).Fails(CryptoErrorCode.AuthenticationFailed);
            (await encryption.DecryptStreamAsync(new MemoryStream([255, 255, 255, 255, 1]), Stream.Null, bob.PrivateKey)).Fails(CryptoErrorCode.InvalidFormat);
            (await encryption.DecryptStreamAsync(new MemoryStream([1]), Stream.Null, bob.PrivateKey)).Fails(CryptoErrorCode.InvalidFormat);
            (await encryption.EncryptStreamAsync(new MemoryStream(), new MemoryStream(), null!)).Fails(CryptoErrorCode.InvalidArgument);

            // The key for a stream is no message, and the other way round.
            byte[] message = encryption.EncryptData(Key, bob.PublicKey).Ok();
            byte[] length = [0, 0, (byte)(message.Length >> 8), (byte)message.Length];
            (await encryption.DecryptStreamAsync(new MemoryStream([.. length, .. message, .. await Encrypt(data)]), Stream.Null, bob.PrivateKey)).Fails(CryptoErrorCode.InvalidFormat);
        }

        private static byte[] Data(int size)
        {
            byte[] data = new byte[size];
            new Random(size).NextBytes(data);
            return data;
        }

        private static async Task<byte[]> Encrypt(byte[] data, bool slow = false)
        {
            MemoryStream output = new();
            Assert.Equal(data.Length, (await Encryption.EncryptAsync(slow ? new SlowStream(data) : new MemoryStream(data), output, Key)).Ok());
            return output.ToArray();
        }

        private static async Task<(CryptoResult<long> Result, byte[] Output)> Decrypt(byte[] encrypted, bool slow = false)
        {
            MemoryStream output = new();
            CryptoResult<long> result = await Encryption.DecryptAsync(slow ? new SlowStream(encrypted) : new MemoryStream(encrypted), output, Key);
            return (result, output.ToArray());
        }

        /// <summary>Returns fewer bytes than the reader asks for.</summary>
        private sealed class SlowStream(byte[] data) : MemoryStream(data)
        {
            private int _step;

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                _step = ((_step * 31) + 1000) % 30_011;
                return new ValueTask<int>(Read(buffer.Span[..Math.Min(buffer.Length, _step + 1)]));
            }
        }

        /// <summary>Never ends, and cancels the operation after some data.</summary>
        private sealed class EndlessStream(CancellationTokenSource source, int cancelAfter) : MemoryStream
        {
            public int Count { get; private set; }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Count += buffer.Length;
                if (Count >= cancelAfter)
                {
                    source.Cancel();
                }

                return new ValueTask<int>(buffer.Length);
            }
        }
    }
}
