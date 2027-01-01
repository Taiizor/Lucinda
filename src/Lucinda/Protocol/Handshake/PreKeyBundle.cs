// <copyright file="PreKeyBundle.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Providers;

namespace Lucinda.Protocol.Handshake
{
    /// <summary>
    /// Everything that is needed to start a session with a user who may be offline.
    /// </summary>
    /// <remarks>
    /// Give every contact a different bundle, because the one-time pre-key in it works only once. Use
    /// <see cref="SecureMessaging.CreatePreKeyBundle"/> to hand out a bundle directly, or
    /// <see cref="PreKeyPublication"/> to let a server distribute bundles.
    /// </remarks>
    public sealed class PreKeyBundle
    {
        private const int MaxKeySize = 8192;
        private readonly byte[] _agreementKey;
        private readonly byte[] _signingKey;

        internal PreKeyBundle(CipherSuite suite, byte[] agreementKey, byte[] signingKey, PublicPreKey signedPreKey, PublicPreKey? oneTimePreKey)
        {
            Suite = suite;
            _agreementKey = agreementKey;
            _signingKey = signingKey;
            SignedPreKey = signedPreKey;
            OneTimePreKey = oneTimePreKey;
        }

        /// <summary>Gets the cipher suite of all keys in the bundle.</summary>
        public CipherSuite Suite { get; }

        /// <summary>
        /// Gets a value indicating whether the bundle has a one-time pre-key. Without one the first message
        /// relies on the signed pre-key alone until the recipient answers.
        /// </summary>
        public bool HasOneTimePreKey => OneTimePreKey != null;

        internal byte[] AgreementKey => _agreementKey;

        internal byte[] SigningKey => _signingKey;

        internal PublicPreKey SignedPreKey { get; }

        internal byte[] GetIdentityDigest(SuiteContext suite)
        {
            return PublicIdentity.FromKeys(suite, _agreementKey, _signingKey).Digest;
        }

        internal PublicPreKey? OneTimePreKey { get; }

        /// <summary>Serializes the bundle. It contains only public keys.</summary>
        /// <returns>The serialized bundle.</returns>
        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            writer.Byte(SuiteContext.FormatVersion).UInt16((ushort)Suite).Vector(_agreementKey).Vector(_signingKey);
            SignedPreKey.Write(writer);
            writer.Bool(OneTimePreKey != null);
            OneTimePreKey?.Write(writer);
            return writer.ToArray();
        }

        /// <summary>
        /// Reads a serialized bundle. The signatures are verified later, when the bundle is used.
        /// </summary>
        /// <param name="data">The serialized bundle.</param>
        /// <returns>The bundle, or a failure when the data is malformed.</returns>
        public static CryptoResult<PreKeyBundle> FromBytes(byte[] data)
        {
            return data == null
                ? CryptoResult<PreKeyBundle>.Failure("Data cannot be null.", CryptoErrorCode.InvalidArgument)
                : Guarded.Run("Reading the pre-key bundle", () =>
                {
                    WireReader reader = new(data);
                    CipherSuite suite = SuiteContext.ReadSuite(reader);
                    PreKeyBundle bundle = new(
                        suite,
                        reader.Vector(MaxKeySize),
                        reader.Vector(MaxKeySize),
                        PublicPreKey.Read(reader),
                        reader.Bool() ? PublicPreKey.Read(reader) : null);
                    reader.End();
                    return bundle;
                });
        }

        /// <summary>Checks that the bundle fits the suite and that the identity signed every pre-key.</summary>
        internal void Verify(SuiteContext suite)
        {
            if (Suite != suite.Id)
            {
                throw new ProtocolException(
                    CryptoErrorCode.InvalidFormat,
                    $"The bundle uses the cipher suite {Suite}, but {suite.Id} is configured.");
            }

            if (_agreementKey.Length != suite.Agreement.PublicKeySize || _signingKey.Length != suite.Signer.PublicKeySize)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The identity keys do not fit the cipher suite.");
            }

            SignedPreKey.Verify(suite, PublicPreKey.SignedPurpose, _agreementKey, _signingKey);
            OneTimePreKey?.Verify(suite, PublicPreKey.OneTimePurpose, _agreementKey, _signingKey);
        }
    }
}
#endif
