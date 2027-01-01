// <copyright file="SenderCertificate.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Lucinda.Utilities;

namespace Lucinda
{
    /// <summary>
    /// The statement of a server that an identity belongs to a user. A user attaches it to first messages, see
    /// <see cref="SecureMessaging.SenderCertificate"/>. The recipient then learns the name of an unknown sender, although the server that
    /// transports the message does not.
    /// </summary>
    public sealed class SenderCertificate
    {
        private const byte CertificateType = 5;
        private const string SignaturePurpose = "sender-certificate";
        private const int MaxSignatureSize = 8192;
        private readonly CipherSuite _suite;
        private readonly byte[] _signature;

        private SenderCertificate(CipherSuite suite, string userId, byte[] identityDigest, (long Start, long Version) deviceList, long expiresAt, byte[] signature)
        {
            _suite = suite;
            UserId = userId;
            IdentityDigest = identityDigest;
            DeviceList = deviceList;
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(expiresAt);
            _signature = signature;
        }

        /// <summary>Gets the name of the user.</summary>
        public string UserId { get; }

        /// <summary>Gets the time after which recipients reject the certificate.</summary>
        public DateTimeOffset ExpiresAt { get; }

        internal byte[] IdentityDigest { get; }

        /// <summary>Gets the start and the version of the device list that the server knew, or zeros when the certificate is for a single identity.</summary>
        internal (long Start, long Version) DeviceList { get; }

        /// <summary>Serializes the certificate.</summary>
        /// <returns>The serialized certificate.</returns>
        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            return writer.Raw(SignedPart(_suite, UserId, IdentityDigest, DeviceList, ExpiresAt.ToUnixTimeSeconds())).Vector(_signature).ToArray();
        }

        /// <summary>Reads a serialized certificate. Recipients verify the signature later, when they get a message with it.</summary>
        /// <param name="data">The serialized certificate.</param>
        /// <returns>The certificate, or a failure when the data is malformed.</returns>
        public static CryptoResult<SenderCertificate> FromBytes(byte[] data)
        {
            return data == null
                ? CryptoResult<SenderCertificate>.Failure("Data cannot be null.", CryptoErrorCode.InvalidArgument)
                : Guarded.Run("Reading the sender certificate", () => Read(data));
        }

        internal static SenderCertificate Create(
            SuiteContext suite,
            string userId,
            byte[] identityDigest,
            (long Start, long Version) deviceList,
            DateTimeOffset expiresAt,
            byte[] privateKey)
        {
            long expires = expiresAt.ToUnixTimeSeconds();
            byte[] signature = suite.Signer.Sign(privateKey, SignaturePurpose, SignedPart(suite.Id, userId, identityDigest, deviceList, expires));
            return new SenderCertificate(suite.Id, userId, identityDigest, deviceList, expires, signature);
        }

        internal static SenderCertificate Read(byte[] data)
        {
            WireReader reader = new(data);
            CipherSuite suite = SuiteContext.ReadSuite(reader);
            if (reader.Byte() != CertificateType)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a sender certificate.");
            }

            string userId = Guarded.RequireName(reader.Text(), nameof(userId));
            byte[] identityDigest = reader.Raw(PublicIdentity.DigestSize);
            (long Start, long Version) deviceList = (reader.Int64(), reader.Int64());
            long expiresAt = reader.Int64();
            if (expiresAt < 0 || expiresAt > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The certificate has an invalid time.");
            }

            SenderCertificate certificate = new(suite, userId, identityDigest, deviceList, expiresAt, reader.Vector(MaxSignatureSize));
            reader.End();
            return certificate;
        }

        /// <summary>Tells whether one of the servers has certified the identity or account, and the certificate is still valid.</summary>
        internal bool Certifies(SuiteContext suite, byte[] identityDigest, IEnumerable<byte[]> trustedKeys, DateTimeOffset now)
        {
            return _suite == suite.Id
                && now < ExpiresAt
                && CryptoHelpers.ConstantTimeEquals(IdentityDigest, identityDigest)
                && trustedKeys.Any(key => suite.Signer.Verify(
                    key, SignaturePurpose, SignedPart(_suite, UserId, IdentityDigest, DeviceList, ExpiresAt.ToUnixTimeSeconds()), _signature));
        }

        private static byte[] SignedPart(CipherSuite suite, string userId, byte[] identityDigest, (long Start, long Version) deviceList, long expiresAt)
        {
            using WireWriter writer = new();
            return writer
                .Byte(SuiteContext.FormatVersion)
                .UInt16((ushort)suite)
                .Byte(CertificateType)
                .Text(userId)
                .Raw(identityDigest)
                .Int64(deviceList.Start)
                .Int64(deviceList.Version)
                .Int64(expiresAt)
                .ToArray();
        }
    }

    /// <summary>
    /// Creates sender certificates. This belongs on the server that knows which user is signed in.
    /// </summary>
    public sealed class SenderCertificateIssuer
    {
        private static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(366);
        private readonly SuiteContext _suite;

        /// <summary>Initializes a new instance of the <see cref="SenderCertificateIssuer"/> class.</summary>
        /// <param name="suite">The cipher suite of the users.</param>
        /// <param name="provider">A provider for algorithms that .NET does not have on this platform.</param>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        public SenderCertificateIssuer(CipherSuite suite = CipherSuite.P384MLKem1024, ICryptoProvider? provider = null)
        {
            try
            {
                _suite = SuiteContext.Create(suite, provider);
            }
            catch (ProtocolException ex)
            {
                throw new PlatformNotSupportedException(ex.Message);
            }
        }

        /// <summary>Gets or sets the clock, so that tests can control it.</summary>
        internal Func<DateTimeOffset> Clock { get; set; } = () => DateTimeOffset.UtcNow;

        /// <summary>
        /// Creates the signing key of the server. The applications of the users need the public key, see
        /// <see cref="SecureMessagingOptions.SenderCertificateKeys"/>.
        /// </summary>
        /// <returns>The key pair.</returns>
        public CryptoResult<AsymmetricKeyPair> GenerateKeyPair()
        {
            return Guarded.Run("Creating the signing key", _suite.Signer.GenerateKeyPair);
        }

        /// <summary>Certifies the identity of a user.</summary>
        /// <param name="userId">The name of the user, which the server has checked.</param>
        /// <param name="publication">The pre-keys that this user has uploaded. They contain the identity.</param>
        /// <param name="claim">The result of <see cref="SecureMessaging.ClaimName"/>, which shows that the uploaded keys really belong to this user.</param>
        /// <param name="privateKey">The private signing key of the server.</param>
        /// <param name="lifetime">How long the certificate is valid. A short time limits what a stolen device can do. A day is a good choice.</param>
        /// <returns>The certificate for the user.</returns>
        public CryptoResult<SenderCertificate> Issue(string userId, PreKeyPublication publication, NameClaim claim, byte[] privateKey, TimeSpan lifetime)
        {
            return Issue(userId, publication?.Suite, claim, () => (publication!.GetIdentity(_suite).Digest, publication.SigningKey, (0, 0)), privateKey, lifetime);
        }

        /// <summary>
        /// Certifies an account with all of its devices, for <see cref="AccountMessaging"/>. Recipients who do not know the account yet reject devices with an older list than this one, so create
        /// new certificates when a device was removed.
        /// </summary>
        /// <param name="userId">The name of the user, which the server has checked.</param>
        /// <param name="devices">The device list that this user has uploaded.</param>
        /// <param name="claim">The result of <see cref="AccountMessaging.ClaimName"/>, which shows that the uploaded list really belongs to this user.</param>
        /// <param name="privateKey">The private signing key of the server.</param>
        /// <param name="lifetime">How long the certificate is valid.</param>
        /// <returns>The certificate for all devices of the user.</returns>
        public CryptoResult<SenderCertificate> Issue(string userId, DeviceList devices, NameClaim claim, byte[] privateKey, TimeSpan lifetime)
        {
            return Issue(userId, devices?.Suite, claim, () => (devices!.Verify(_suite).GetAccountDigest(_suite), devices.AccountKey, (devices.Start, devices.Version)), privateKey, lifetime);
        }

        private CryptoResult<SenderCertificate> Issue(
            string userId,
            CipherSuite? suite,
            NameClaim claim,
            Func<(byte[] Digest, byte[] PublicKey, (long Start, long Version) DeviceList)> owner,
            byte[] privateKey,
            TimeSpan lifetime)
        {
            return Guarded.Run("Creating the sender certificate", () =>
            {
                Guarded.RequireName(userId, nameof(userId));
                if (privateKey == null || claim == null || suite != _suite.Id)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidArgument, "Keys of the same cipher suite, a name claim and a private key are required.");
                }

                if (lifetime <= TimeSpan.Zero || lifetime > MaxLifetime)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The lifetime must be between 0 and 366 days.");
                }

                (byte[] digest, byte[] publicKey, (long Start, long Version) deviceList) = owner();
                claim.Verify(_suite, userId, digest, publicKey);
                return SenderCertificate.Create(_suite, userId, digest, deviceList, Clock() + lifetime, privateKey);
            });
        }
    }
}
#endif
