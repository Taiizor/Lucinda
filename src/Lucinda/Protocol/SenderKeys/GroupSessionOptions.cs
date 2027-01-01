// <copyright file="GroupSessionOptions.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Providers;

namespace Lucinda.Protocol.SenderKeys
{
    /// <summary>
    /// Configuration options for <see cref="GroupSession"/>.
    /// </summary>
    public sealed class GroupSessionOptions
    {
        /// <summary>
        /// Gets or sets the cipher suite. All members need the same one.
        /// </summary>
        /// <value>The default is <see cref="CipherSuite.P384MLKem1024"/>.</value>
        public CipherSuite Suite { get; set; } = CipherSuite.P384MLKem1024;

        /// <summary>
        /// Gets or sets the provider of the public-key algorithms.
        /// </summary>
        /// <value>The default is <c>null</c>, which means <see cref="DotNetCryptoProvider"/>.</value>
        public ICryptoProvider? CryptoProvider { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether messages carry a post-quantum signature next to the classical one. It adds
        /// 4627 bytes to every message (3309 with <see cref="CipherSuite.X25519MLKem768"/>). Without it, a quantum attacker who is active during the
        /// conversation can forge messages. The confidentiality of the messages does not depend on it.
        /// </summary>
        /// <value>The default is <c>true</c>.</value>
        public bool PostQuantumSignatures { get; set; } = true;

        /// <summary>
        /// Gets or sets how many messages are sent with one sender key.
        /// </summary>
        /// <value>The default is 1000.</value>
        public int MaxMessagesPerKey { get; set; } = 1000;

        /// <summary>
        /// Gets or sets how long a sender key is used. A new key is what makes a group recover from a compromise.
        /// </summary>
        /// <value>The default is 7 days.</value>
        public TimeSpan KeyLifetime { get; set; } = TimeSpan.FromDays(7);

        /// <summary>
        /// Gets or sets how many messages may be missing between two received messages of a member.
        /// </summary>
        /// <value>The default is 1000.</value>
        public int MaxSkippedMessages { get; set; } = 1000;

        /// <summary>
        /// Gets or sets how long the key of a message that has not arrived is kept.
        /// </summary>
        /// <value>The default is 30 days.</value>
        public TimeSpan MessageKeyLifetime { get; set; } = TimeSpan.FromDays(30);

        /// <summary>Gets or sets the clock, so that tests can control it.</summary>
        internal Func<DateTimeOffset> Clock { get; set; } = () => DateTimeOffset.UtcNow;

        internal GroupSessionOptions Clone()
        {
            return (GroupSessionOptions)MemberwiseClone();
        }

        internal void Validate()
        {
            if (MaxMessagesPerKey < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(MaxMessagesPerKey), MaxMessagesPerKey, "The value must be positive.");
            }

            if (MaxSkippedMessages is < 0 or > 100_000)
            {
                throw new ArgumentOutOfRangeException(nameof(MaxSkippedMessages), MaxSkippedMessages, "The value must be between 0 and 100000.");
            }

            if (KeyLifetime <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(KeyLifetime), KeyLifetime, "The value must be positive.");
            }

            if (MessageKeyLifetime <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(MessageKeyLifetime), MessageKeyLifetime, "The value must be positive.");
            }
        }
    }
}
#endif
