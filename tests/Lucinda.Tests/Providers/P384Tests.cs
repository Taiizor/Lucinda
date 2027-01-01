// <copyright file="P384Tests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Providers;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using System.Security.Cryptography;
using Xunit;

namespace Lucinda.Tests.Providers
{
    /// <summary>
    /// P-384 comes from .NET, and in the browser from BouncyCastle. A user in the browser has to understand a user on a server, so both
    /// implementations have to pass the same tests.
    /// </summary>
    public class P384Tests
    {
        public static TheoryData<string> Implementations()
        {
            TheoryData<string> data = [TestSetup.Managed];
            if (!OperatingSystem.IsBrowser())
            {
                data.Add(TestSetup.Native);
            }

            return data;
        }

        [Fact]
        public void BouncyCastle_IsOnlyUsedWhereDotNetHasNoP384()
        {
            ICryptoProvider dotNet = DotNetCryptoProvider.Instance;
            ICryptoProvider bouncyCastle = BouncyCastleCryptoProvider.Instance;
            Assert.Equal(OperatingSystem.IsBrowser(), dotNet.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384) == null);
            Assert.Equal(OperatingSystem.IsBrowser(), dotNet.GetSignature(SignatureAlgorithm.EcdsaP384) == null);
            Assert.Equal(OperatingSystem.IsBrowser(), bouncyCastle.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384) != null);
            Assert.Equal(OperatingSystem.IsBrowser(), bouncyCastle.GetSignature(SignatureAlgorithm.EcdsaP384) != null);
        }

        // NIST CAVP, KAS_ECC_CDH_PrimitiveTest, P-384, count 0. IKeyAgreement returns the SHA-384 hash of the shared secret.
        [Theory]
        [MemberData(nameof(Implementations))]
        public void Ecdh_MatchesTheNistVector(string implementation)
        {
            byte[] privateKey = PrivateKey("3cc3122a68f0d95027ad38c067916ba0eb8c38894d22e1b15618b6818a661774ad463b205da88cf699ab4d43c9cf98a1");
            byte[] publicKey = Hex(
                // The other coordinate ends with an even byte (7a).
                "02" +
                "a7c76b970c3b5fe8b05d2838ae04ab47697b9eaf52e764592efda27fe7513272734466b400091adbf2d68c58e0c50066");
            byte[] secret = Hex("5f9d29dc5e31a163060356213669c8ce132e22f57c9a04f40ba7fcead493b457e5621e766c40a2e3d4d6a04b25e533f1");
            Assert.Equal(SHA384.HashData(secret), Agreement(implementation).DeriveSharedSecret(privateKey, publicKey));
        }

        // RFC 6979, appendix A.2.6, P-384 with SHA-384.
        [Theory]
        [MemberData(nameof(Implementations))]
        public void Ecdsa_MatchesTheRfc(string implementation)
        {
            byte[] publicKey = Hex(
                // The other coordinate ends with an even byte (20).
                "02" +
                "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13");
            byte[] signature = Hex(
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46" +
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8");
            ISignatureScheme scheme = Signature(implementation);
            Assert.True(scheme.Verify(publicKey, "sample"u8.ToArray(), signature));
            Assert.False(scheme.Verify(publicKey, "test"u8.ToArray(), signature));

            byte[] privateKey = PrivateKey("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5");
            byte[] own = scheme.Sign(privateKey, [1, 2, 3]);
            Assert.True(scheme.Verify(publicKey, [1, 2, 3], own));
            Assert.Equal(scheme.SignatureSize, own.Length);
            Assert.NotEqual(own, scheme.Sign(privateKey, [1, 2, 3]));
            Assert.False(scheme.Verify(publicKey, [1, 2, 3], own[1..]));
            Assert.False(scheme.Verify(publicKey, [1, 2, 3], []));
            Assert.False(scheme.Verify(publicKey, [1, 2, 3], new byte[96]));
        }

        [Fact]
        public void BothImplementations_UnderstandEachOther()
        {
            Assert.SkipWhen(OperatingSystem.IsBrowser(), ".NET has no P-384 in the browser.");
            for (int i = 0; i < 20; i++)
            {
                foreach ((string a, string b) in new[] { (TestSetup.Managed, TestSetup.Native), (TestSetup.Native, TestSetup.Managed) })
                {
                    using AsymmetricKeyPair first = Agreement(a).GenerateKeyPair();
                    using AsymmetricKeyPair second = Agreement(b).GenerateKeyPair();
                    Assert.Equal(Agreement(a).PublicKeySize, first.PublicKey.Length);
                    byte[] secret = Agreement(a).DeriveSharedSecret(first.PrivateKey, second.PublicKey);
                    Assert.Equal(secret, Agreement(b).DeriveSharedSecret(first.PrivateKey, second.PublicKey));
                    Assert.Equal(secret, Agreement(b).DeriveSharedSecret(second.PrivateKey, first.PublicKey));

                    using AsymmetricKeyPair signer = Signature(a).GenerateKeyPair();
                    byte[] signature = Signature(b).Sign(signer.PrivateKey, [1, 2, 3]);
                    Assert.True(Signature(a).Verify(signer.PublicKey, [1, 2, 3], signature));
                    Assert.True(Signature(b).Verify(signer.PublicKey, [1, 2, 3], signature));
                    signature[i] ^= 1;
                    Assert.False(Signature(a).Verify(signer.PublicKey, [1, 2, 3], signature));
                }
            }
        }

        [Theory]
        [MemberData(nameof(Implementations))]
        public void InvalidKeys_AreRejected(string implementation)
        {
            IKeyAgreement ecdh = Agreement(implementation);
            ISignatureScheme ecdsa = Signature(implementation);
            using AsymmetricKeyPair pair = ecdh.GenerateKeyPair();

            // No point has x = 1. The prime stands for x = 0, which has one, but only the smallest encoding is valid.
            byte[] offCurve = [0x02, .. new byte[47], 1];
            byte[] notReduced = Hex("02FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF");
            byte[] outOfRange = [0x02, .. Enumerable.Repeat((byte)0xFF, 48)];
            byte[] wrongType = [0x04, .. pair.PublicKey[1..]];
            byte[] uncompressed = [0x04, .. pair.PublicKey[1..], .. new byte[48]];
            foreach (byte[] publicKey in new[] { offCurve, notReduced, outOfRange, wrongType, uncompressed, new byte[49], new byte[1], [] })
            {
                Assert.ThrowsAny<CryptographicException>(() => ecdh.DeriveSharedSecret(pair.PrivateKey, publicKey));
                Assert.ThrowsAny<CryptographicException>(() => ecdsa.Verify(publicKey, [1], new byte[ecdsa.SignatureSize]));
            }

            byte[] p256 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(new ECPrivateKeyParameters(
                "ECDSA", BigInteger.Two, ECNamedDomainParameters.LookupOid(SecObjectIdentifiers.SecP256r1))).GetDerEncoded();
            byte[] damaged = [.. pair.PrivateKey];
            damaged[0] ^= 1;
            foreach (byte[] privateKey in new[] { p256, damaged, pair.PrivateKey[..^1], pair.PrivateKey[..20], new byte[185], new byte[1], [] })
            {
                Assert.ThrowsAny<CryptographicException>(() => ecdh.DeriveSharedSecret(privateKey, pair.PublicKey));
                Assert.ThrowsAny<CryptographicException>(() => ecdsa.Sign(privateKey, [1]));
            }

            // Some changes give another valid key. All others have to be reported as a cryptographic error.
            for (int i = 0; i < pair.PrivateKey.Length; i++)
            {
                byte[] changed = [.. pair.PrivateKey];
                changed[i] ^= 0x41;
                Exception? error = Record.Exception(() => ecdsa.Sign(changed, [1]));
                Assert.True(error is null or CryptographicException, $"Byte {i}: {error}");
            }
        }

        private static IKeyAgreement Agreement(string implementation)
        {
            return implementation == TestSetup.Managed ? P384.Agreement : DotNetCryptoProvider.Instance.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384)!;
        }

        private static ISignatureScheme Signature(string implementation)
        {
            return implementation == TestSetup.Managed ? P384.Signature : DotNetCryptoProvider.Instance.GetSignature(SignatureAlgorithm.EcdsaP384)!;
        }

        private static byte[] PrivateKey(string value)
        {
            return PrivateKeyInfoFactory.CreatePrivateKeyInfo(new ECPrivateKeyParameters(
                "ECDSA", new BigInteger(value, 16), ECNamedDomainParameters.LookupOid(SecObjectIdentifiers.SecP384r1))).GetDerEncoded();
        }

        private static byte[] Hex(string value)
        {
            return Convert.FromHexString(value);
        }
    }
}
