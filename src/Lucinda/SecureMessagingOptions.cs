// <copyright file="SecureMessagingOptions.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Providers;

namespace Lucinda
{
    /// <summary>
    /// Configuration options for <see cref="SecureMessaging"/>.
    /// </summary>
    public sealed class SecureMessagingOptions
    {
        /// <summary>
        /// Gets or sets the cipher suite. Both sides of a conversation need the same one.
        /// </summary>
        /// <value>The default is <see cref="CipherSuite.P384MLKem1024"/>.</value>
        public CipherSuite Suite { get; set; } = CipherSuite.P384MLKem1024;

        /// <summary>
        /// Gets or sets the provider of the public-key algorithms. It is needed where
        /// <see cref="DotNetCryptoProvider.IsPostQuantumSupported"/> is <c>false</c>, and for
        /// <see cref="CipherSuite.X25519MLKem768"/>.
        /// </summary>
        /// <value>The default is <c>null</c>, which means <see cref="DotNetCryptoProvider"/>.</value>
        public ICryptoProvider? CryptoProvider { get; set; }

        /// <summary>
        /// Gets or sets the storage that keeps the identity, the pre-keys and the sessions between two runs of the
        /// application. Lucinda encrypts everything with <see cref="StorageKey"/> before it stores it.
        /// </summary>
        /// <remarks>
        /// Never restore an old copy of the storage while the conversation goes on, because keys would be used again. When a second instance
        /// opens the storage, the first one can no longer change anything, and its methods fail with
        /// <see cref="CryptoErrorCode.StorageFailed"/>.
        /// </remarks>
        /// <value>The default is <c>null</c>, which keeps everything in memory only.</value>
        public ISessionStorage? SessionStorage { get; set; }

        /// <summary>
        /// Gets or sets the 32-byte key that encrypts the content of <see cref="SessionStorage"/>. It is required together
        /// with it. Keep the key in the key store of the operating system, or derive it from a password.
        /// </summary>
        public byte[]? StorageKey { get; set; }

        /// <summary>
        /// Gets or sets how many messages may be missing between two received messages.
        /// </summary>
        /// <value>The default is 1000.</value>
        public int MaxSkippedMessages { get; set; } = 1000;

        /// <summary>
        /// Gets or sets how many message keys a session keeps for messages that have not arrived. The oldest ones are
        /// dropped first.
        /// </summary>
        /// <value>The default is 2000.</value>
        public int MaxStoredMessageKeys { get; set; } = 2000;

        /// <summary>
        /// Gets or sets how long a session keeps the key of a message that has not arrived.
        /// </summary>
        /// <value>The default is 30 days.</value>
        public TimeSpan MessageKeyLifetime { get; set; } = TimeSpan.FromDays(30);

        /// <summary>
        /// Gets or sets the number of messages between two post-quantum key exchanges in a session. Each exchange makes the
        /// session recover from a compromise against quantum attackers, and adds about 1.6 KB to the messages that carry it
        /// (about 1.2 KB with <see cref="CipherSuite.X25519MLKem768"/>). Zero exchanges keys all the time.
        /// The two sides may use different values.
        /// </summary>
        /// <value>The default is 0.</value>
        public int PostQuantumRatchetInterval { get; set; }

        /// <summary>
        /// Gets or sets how many one-time pre-keys <see cref="SecureMessaging.CreatePreKeyPublication"/> creates by default.
        /// </summary>
        /// <value>The default is 100.</value>
        public int OneTimePreKeyCount { get; set; } = 100;

        /// <summary>
        /// Gets or sets how many unused one-time pre-keys are kept. The oldest ones are dropped first.
        /// </summary>
        /// <value>The default is 1000.</value>
        public int MaxOneTimePreKeys { get; set; } = 1000;

        /// <summary>
        /// Gets or sets the age at which the signed pre-key is replaced. The replacement happens when the next bundle or
        /// publication is created.
        /// </summary>
        /// <value>The default is 7 days.</value>
        public TimeSpan SignedPreKeyRotationInterval { get; set; } = TimeSpan.FromDays(7);

        /// <summary>
        /// Gets or sets how long a replaced signed pre-key is kept for contacts who still have an old bundle.
        /// </summary>
        /// <value>The default is 30 days.</value>
        public TimeSpan SignedPreKeyRetention { get; set; } = TimeSpan.FromDays(30);

        /// <summary>
        /// Gets or sets how many earlier sessions are kept per peer. They are needed when both sides start a session at the
        /// same time, and for messages that arrive late. Sessions that the peer never answered are dropped first.
        /// </summary>
        /// <value>The default is 5, and the minimum is 1.</value>
        public int MaxArchivedSessions { get; set; } = 5;

        /// <summary>
        /// Gets or sets the time after which an earlier session is deleted, and after which a session that the peer never
        /// answered can no longer be used for sending.
        /// </summary>
        /// <value>The default is 30 days.</value>
        public TimeSpan StaleSessionLifetime { get; set; } = TimeSpan.FromDays(30);

        /// <summary>Gets or sets the clock, so that tests can control it.</summary>
        internal Func<DateTimeOffset> Clock { get; set; } = () => DateTimeOffset.UtcNow;

        internal SecureMessagingOptions Clone()
        {
            SecureMessagingOptions copy = (SecureMessagingOptions)MemberwiseClone();
            copy.StorageKey = StorageKey == null ? null : [.. StorageKey];
            return copy;
        }

        internal void Validate()
        {
            RequireRange(MaxSkippedMessages, 0, 100_000, nameof(MaxSkippedMessages));
            RequireRange(MaxStoredMessageKeys, 0, 1_000_000, nameof(MaxStoredMessageKeys));
            RequireRange(PostQuantumRatchetInterval, 0, 1_000_000, nameof(PostQuantumRatchetInterval));
            RequireRange(OneTimePreKeyCount, 0, 10_000, nameof(OneTimePreKeyCount));
            RequireRange(MaxOneTimePreKeys, 1, 1_000_000, nameof(MaxOneTimePreKeys));
            RequireRange(MaxArchivedSessions, 1, 1000, nameof(MaxArchivedSessions));
            RequirePositive(MessageKeyLifetime, nameof(MessageKeyLifetime));
            RequirePositive(SignedPreKeyRotationInterval, nameof(SignedPreKeyRotationInterval));
            RequirePositive(SignedPreKeyRetention, nameof(SignedPreKeyRetention));
            RequirePositive(StaleSessionLifetime, nameof(StaleSessionLifetime));
            if (SessionStorage != null && StorageKey?.Length != 32)
            {
                throw new ArgumentException("SessionStorage needs a StorageKey of 32 bytes.", nameof(StorageKey));
            }
        }

        private static void RequireRange(int value, int min, int max, string name)
        {
            if (value < min || value > max)
            {
                throw new ArgumentOutOfRangeException(name, value, $"The value must be between {min} and {max}.");
            }
        }

        private static void RequirePositive(TimeSpan value, string name)
        {
            if (value <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(name, value, "The value must be positive.");
            }
        }
    }
}
#endif
