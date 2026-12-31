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
                WritesUntilFailure = int.MaxValue;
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
}
