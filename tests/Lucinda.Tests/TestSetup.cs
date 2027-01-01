// <copyright file="TestSetup.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Providers;
using System.Collections.Concurrent;
using Xunit;

namespace Lucinda.Tests
{
    /// <summary>
    /// The combinations of cipher suite and provider that this platform supports.
    /// </summary>
    internal static class TestSetup
    {
        public const string Native = ".NET";
        public const string Managed = "BouncyCastle";

        /// <summary>The provider for tests that only need one: the native one where it is complete.</summary>
        public static ICryptoProvider DefaultProvider =>
            DotNetCryptoProvider.IsPostQuantumSupported ? DotNetCryptoProvider.Instance : BouncyCastleCryptoProvider.Instance;

        public static ICryptoProvider Provider(string name)
        {
            return name == Native ? DotNetCryptoProvider.Instance : BouncyCastleCryptoProvider.Instance;
        }

        public static TheoryData<CipherSuite, string> Suites()
        {
            TheoryData<CipherSuite, string> data = new()
            {
                { CipherSuite.P384MLKem1024, Managed },
                { CipherSuite.X25519MLKem768, Managed },
                { CipherSuite.ClassicalP384, OperatingSystem.IsBrowser() ? Managed : Native },
            };
            if (DotNetCryptoProvider.IsPostQuantumSupported)
            {
                data.Add(CipherSuite.P384MLKem1024, Native);
            }

            return data;
        }

        public static T Ok<T>(this CryptoResult<T> result)
        {
            Assert.True(result.IsSuccess, result.IsSuccess ? null : $"{result.ErrorCode}: {result.Error}");
            return result.Value;
        }

        public static void Fails<T>(this CryptoResult<T> result, params CryptoErrorCode[] codes)
        {
            Assert.True(result.IsFailure, "The operation succeeded unexpectedly.");
            Assert.True(codes.Contains(result.ErrorCode), $"Expected {string.Join(" or ", codes)}, but got {result.ErrorCode}: {result.Error}");
        }
    }

    /// <summary>A clock that only moves when a test moves it.</summary>
    internal sealed class TestClock
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public DateTimeOffset Read()
        {
            return Now;
        }

        public void Advance(TimeSpan time)
        {
            Now += time;
        }
    }

    /// <summary>A storage that keeps records in memory, can be copied, and can be made to fail.</summary>
    internal sealed class TestStorage : ISessionStorage
    {
        public ConcurrentDictionary<string, byte[]> Records { get; private init; } = new();

        /// <summary>Gets or sets the number of write operations that succeed before the next ones fail.</summary>
        public int WritesUntilFailure { get; set; } = int.MaxValue;

        /// <summary>Gets or sets a value indicating whether all operations fail after <see cref="WritesUntilFailure"/>, also deletions, and not only one write.</summary>
        public bool StaysFull { get; set; }

        /// <summary>Gets or sets a value indicating whether an operation that fails has happened nevertheless, for example because the answer of a database got lost.</summary>
        public bool FailsTooLate { get; set; }

        /// <summary>Gets or sets an action that runs after every write and every deletion.</summary>
        public Action AfterWrite { get; set; } = () => { };

        public string ProviderName => "Test";

        public TestStorage Copy()
        {
            return new TestStorage { Records = new(Records.Select(pair => new KeyValuePair<string, byte[]>(pair.Key, [.. pair.Value]))) };
        }

        public CryptoResult<bool> StoreSession(string sessionId, byte[] sessionData)
        {
            if (WritesUntilFailure <= 0)
            {
                WritesUntilFailure = StaysFull ? 0 : int.MaxValue;
                if (FailsTooLate)
                {
                    Records[sessionId] = [.. sessionData];
                }

                return CryptoResult<bool>.Failure("The disk is full.");
            }

            WritesUntilFailure--;
            Records[sessionId] = [.. sessionData];
            AfterWrite();
            return CryptoResult<bool>.Success(true);
        }

        public CryptoResult<byte[]> LoadSession(string sessionId)
        {
            return CryptoResult<byte[]>.Success([.. Records[sessionId]]);
        }

        public CryptoResult<bool> DeleteSession(string sessionId)
        {
            if (StaysFull && WritesUntilFailure-- <= 0)
            {
                if (FailsTooLate)
                {
                    Records.TryRemove(sessionId, out _);
                }

                return CryptoResult<bool>.Failure("The disk is full.");
            }

            bool removed = Records.TryRemove(sessionId, out _);
            AfterWrite();
            return CryptoResult<bool>.Success(removed);
        }

        public CryptoResult<bool> SessionExists(string sessionId)
        {
            return CryptoResult<bool>.Success(Records.ContainsKey(sessionId));
        }

        public CryptoResult<string[]> GetAllSessionIds()
        {
            return CryptoResult<string[]>.Success([.. Records.Keys]);
        }
    }

    /// <summary>
    /// A storage whose operations never complete at once. It fails when two operations overlap, and can be stopped for a while.
    /// </summary>
    internal sealed class AsyncTestStorage(TestStorage? content = null) : IAsyncSessionStorage
    {
        private TaskCompletionSource? _held;
        private int _running;

        public TestStorage Content { get; } = content ?? new TestStorage();

        /// <summary>Gets or sets the number of operations that succeed before all others fail.</summary>
        public int CallsUntilFailure { get; set; } = int.MaxValue;

        /// <summary>Lets all operations wait for <see cref="Release"/>.</summary>
        public void Hold()
        {
            _held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public void Release()
        {
            TaskCompletionSource? held = _held;
            _held = null;
            held?.SetResult();
        }

        public ValueTask StoreAsync(string name, byte[] data)
        {
            return new ValueTask(Run(() => Content.StoreSession(name, data).Ok()));
        }

        public ValueTask<byte[]?> LoadAsync(string name)
        {
            return new ValueTask<byte[]?>(Run(() => Content.Records.TryGetValue(name, out byte[]? data) ? data.ToArray() : null));
        }

        public ValueTask DeleteAsync(string name)
        {
            return new ValueTask(Run(() => Content.DeleteSession(name).Ok()));
        }

        public ValueTask<IReadOnlyCollection<string>> ListAsync()
        {
            return new ValueTask<IReadOnlyCollection<string>>(Run<IReadOnlyCollection<string>>(() => Content.GetAllSessionIds().Ok()));
        }

        private Task<T> Run<T>(Func<T> action)
        {
            if (Interlocked.Increment(ref _running) != 1)
            {
                throw new InvalidOperationException("Two operations use the storage at the same time.");
            }

            // Like a real storage it does not need the thread of the caller.
            return Task.Run(async () =>
            {
                try
                {
                    if (_held is { } held)
                    {
                        await held.Task;
                    }

                    return CallsUntilFailure-- > 0 ? action() : throw new IOException("The disk is full.");
                }
                finally
                {
                    Interlocked.Decrement(ref _running);
                }
            });
        }
    }
}
