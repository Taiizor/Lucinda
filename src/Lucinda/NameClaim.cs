// <copyright file="NameClaim.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Lucinda.Utilities;

namespace Lucinda
{
    /// <summary>
    /// The statement of a user that an identity or an account goes by a name. It is signed with the key of the identity or account, which public keys alone are not: everybody can upload the
    /// public keys of somebody else. Without the claim Mallory could do that under her own name, and a server would tell others that messages of Bob come from Mallory.
    /// </summary>
    /// <remarks>
    /// Create it with <see cref="SecureMessaging.ClaimName"/> or <see cref="AccountMessaging.ClaimName"/> when the user registers, and upload it. A server keeps it, because
    /// <see cref="SenderCertificateIssuer"/> needs it for every certificate. It contains no secrets and does not expire. A claim does not show that the user has a right to the name. That
    /// is for the server to decide.
    /// </remarks>
    public sealed class NameClaim
    {
        private const byte ClaimType = 10;
        private const string SignaturePurpose = "name-claim";
        private const int MaxSignatureSize = 8192;
        private readonly CipherSuite _suite;
        private readonly long _createdAt;
        private readonly byte[] _signature;

        private NameClaim(CipherSuite suite, string userId, long createdAt, byte[] signature)
        {
            _suite = suite;
            UserId = userId;
            _createdAt = createdAt;
            _signature = signature;
        }

        /// <summary>Gets the name of the user.</summary>
        public string UserId { get; }

        /// <summary>Gets the time at which the user made the claim, according to the clock of the user.</summary>
        public DateTimeOffset CreatedAt => DateTimeOffset.FromUnixTimeSeconds(_createdAt);

        /// <summary>Serializes the claim.</summary>
        /// <returns>The serialized claim.</returns>
        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            return WriteHeader(writer, _suite).Text(UserId).Int64(_createdAt).Vector(_signature).ToArray();
        }

        /// <summary>Reads a serialized claim. Its signature is verified when it is used.</summary>
        /// <param name="data">The serialized claim.</param>
        /// <returns>The claim, or a failure when the data is malformed.</returns>
        public static CryptoResult<NameClaim> FromBytes(byte[] data)
        {
            return data == null
                ? CryptoResult<NameClaim>.Failure("Data cannot be null.", CryptoErrorCode.InvalidArgument)
                : Guarded.Run("Reading the name claim", () => Read(data));
        }

        internal static NameClaim Read(byte[] data)
        {
            WireReader reader = new(data);
            CipherSuite suite = SuiteContext.ReadSuite(reader);
            if (reader.Byte() != ClaimType)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a name claim.");
            }

            string userId = Guarded.RequireName(reader.Text(), nameof(userId));
            long createdAt = reader.Int64();
            if (createdAt < 0 || createdAt > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The claim has an invalid time.");
            }

            NameClaim claim = new(suite, userId, createdAt, reader.Vector(MaxSignatureSize));
            reader.End();
            return claim;
        }

        /// <summary>Claims a name for an identity or account.</summary>
        /// <param name="suite">The cipher suite.</param>
        /// <param name="userId">The name.</param>
        /// <param name="digest">The digest of the identity or account.</param>
        /// <param name="privateKey">The signing key that belongs to the digest.</param>
        /// <param name="now">The time.</param>
        internal static NameClaim Create(SuiteContext suite, string userId, byte[] digest, byte[] privateKey, DateTimeOffset now)
        {
            long createdAt = now.ToUnixTimeSeconds();
            byte[] signature = suite.Signer.Sign(privateKey, SignaturePurpose, SignedPart(suite.Id, Guarded.RequireName(userId, nameof(userId)), digest, createdAt));
            return new NameClaim(suite.Id, userId, createdAt, signature);
        }

        /// <summary>Fails when the owner of the keys has not claimed the name.</summary>
        internal void Verify(SuiteContext suite, string userId, byte[] digest, byte[] publicKey)
        {
            if (_suite != suite.Id
                || UserId != userId
                || !suite.Signer.Verify(publicKey, SignaturePurpose, SignedPart(_suite, UserId, digest, _createdAt), _signature))
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, $"The owner of the keys has not claimed the name '{userId}'.");
            }
        }

        private static byte[] SignedPart(CipherSuite suite, string userId, byte[] digest, long createdAt)
        {
            using WireWriter writer = new();
            return WriteHeader(writer, suite).Text(userId).Int64(createdAt).Raw(digest).ToArray();
        }

        private static WireWriter WriteHeader(WireWriter writer, CipherSuite suite)
        {
            return writer.Byte(SuiteContext.FormatVersion).UInt16((ushort)suite).Byte(ClaimType);
        }
    }
}
#endif
