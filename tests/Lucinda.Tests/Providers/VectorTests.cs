// <copyright file="VectorTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.KeyDerivation;
using Lucinda.Providers;
using System.Security.Cryptography;
using Xunit;

namespace Lucinda.Tests.Providers
{
    /// <summary>
    /// Published test vectors, and comparisons between the two independent implementations.
    /// </summary>
    public class VectorTests
    {
        // RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA), appendix C: the seeds are 00 01 02 ..., and the values here are the SHA-256 hashes
        // of the public keys in the RFCs.
        [Theory]
        [InlineData(KeyEncapsulationAlgorithm.MLKem768, "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9")]
        [InlineData(KeyEncapsulationAlgorithm.MLKem1024, "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530")]
        public void MLKem_DerivesTheKeysOfTheRfc(KeyEncapsulationAlgorithm algorithm, string expected)
        {
            byte[] seed = Sequence(64);
            Org.BouncyCastle.Crypto.Parameters.MLKemParameters parameters = algorithm == KeyEncapsulationAlgorithm.MLKem768
                ? Org.BouncyCastle.Crypto.Parameters.MLKemParameters.ml_kem_768
                : Org.BouncyCastle.Crypto.Parameters.MLKemParameters.ml_kem_1024;
            byte[] managed = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters.FromSeed(parameters, seed).GetPublicKeyEncoded();
            Assert.Equal(expected, Hash(managed));

            // The provider has to accept the seed as the private key for this public key.
            foreach (IKeyEncapsulation kem in Implementations(provider => provider.GetKeyEncapsulation(algorithm)))
            {
                Assert.Equal(managed.Length, kem.EncapsulationKeySize);
                kem.Encapsulate(managed, out byte[] ciphertext, out byte[] secret);
                Assert.Equal(kem.CiphertextSize, ciphertext.Length);
                Assert.Equal(secret, kem.Decapsulate(seed, ciphertext));
            }
        }

        [Theory]
        [InlineData(SignatureAlgorithm.MLDsa65, "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9")]
        [InlineData(SignatureAlgorithm.MLDsa87, "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd")]
        public void MLDsa_DerivesTheKeysOfTheRfc(SignatureAlgorithm algorithm, string expected)
        {
            byte[] seed = Sequence(32);
            Org.BouncyCastle.Crypto.Parameters.MLDsaParameters parameters = algorithm == SignatureAlgorithm.MLDsa65
                ? Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65
                : Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_87;
            byte[] managed = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.FromSeed(parameters, seed).GetPublicKeyEncoded();
            Assert.Equal(expected, Hash(managed));

            foreach (ISignatureScheme scheme in Implementations(provider => provider.GetSignature(algorithm)))
            {
                Assert.Equal(managed.Length, scheme.PublicKeySize);
                byte[] signature = scheme.Sign(seed, [1, 2, 3]);
                Assert.Equal(scheme.SignatureSize, signature.Length);
                Assert.True(scheme.Verify(managed, [1, 2, 3], signature));
                Assert.False(scheme.Verify(managed, [1, 2, 4], signature));
            }
        }

        [Theory]
        [InlineData(KeyEncapsulationAlgorithm.MLKem768)]
        [InlineData(KeyEncapsulationAlgorithm.MLKem1024)]
        public void MLKem_IsTheSameInBothImplementations(KeyEncapsulationAlgorithm algorithm)
        {
            Assert.SkipUnless(DotNetCryptoProvider.IsPostQuantumSupported, "The platform has no ML-KEM.");
            IKeyEncapsulation[] kems = Implementations(provider => provider.GetKeyEncapsulation(algorithm));
            Assert.Equal(2, kems.Length);
            foreach ((IKeyEncapsulation a, IKeyEncapsulation b) in new[] { (kems[0], kems[1]), (kems[1], kems[0]) })
            {
                using AsymmetricKeyPair pair = a.GenerateKeyPair();
                b.Encapsulate(pair.PublicKey, out byte[] ciphertext, out byte[] secret);
                Assert.Equal(secret, a.Decapsulate(pair.PrivateKey, ciphertext));
                Assert.Equal(secret, b.Decapsulate(pair.PrivateKey, ciphertext));

                // Implicit rejection: a wrong ciphertext gives another secret, and both give the same one.
                ciphertext[5] ^= 1;
                byte[] rejected = a.Decapsulate(pair.PrivateKey, ciphertext);
                Assert.NotEqual(secret, rejected);
                Assert.Equal(rejected, b.Decapsulate(pair.PrivateKey, ciphertext));
            }
        }

        /// <summary>The CI job with OpenSSL 3.5 sets the variable, so the native tests cannot be skipped there unnoticed.</summary>
        [Fact]
        public void NativePostQuantumSupport_IsThereWhenItIsExpected()
        {
            Assert.SkipUnless(Environment.GetEnvironmentVariable("LUCINDA_REQUIRE_NATIVE_PQC") == "1", "Not required here.");
            Assert.True(DotNetCryptoProvider.IsPostQuantumSupported);
        }

        // RFC 7748, section 6.1.
        [Fact]
        public void X25519_MatchesTheRfc()
        {
            BouncyCastleCurve25519 x25519 = new();
            byte[] alicePrivate = Hex("77076d0a7318a57d3c16c17251b26645" + "df4c2f87ebc0992ab177fba51db92c2a");
            byte[] bobPrivate = Hex("5dab087e624a8a4b79e17f8b83800ee6" + "6f3bb1292618b6fd1c2f8b27ff88e0eb");
            byte[] alicePublic = Hex("8520f0098930a754748b7ddcb43ef75a" + "0dbf3a0d26381af4eba4a98eaa9b4e6a");
            byte[] bobPublic = Hex("de9edb7d7b7dc1b4d35b61c2ece43537" + "3f8343c85b78674dadfc7e146f882b4f");
            byte[] shared = Hex("4a5d9d5ba4ce2de1728e3bf480350f25" + "e07e21c947d19e3376f09b3c1e161742");
            Assert.Equal(alicePublic, x25519.GetPublicKey(alicePrivate).Ok());
            Assert.Equal(bobPublic, x25519.GetPublicKey(bobPrivate).Ok());
            Assert.Equal(shared, x25519.ComputeSharedSecret(alicePrivate, bobPublic).Ok());
            Assert.Equal(shared, x25519.ComputeSharedSecret(bobPrivate, alicePublic).Ok());
            Assert.True(x25519.ValidatePublicKey(bobPublic));
            Assert.False(x25519.ValidatePublicKey(new byte[32]));
            Assert.False(x25519.ValidatePublicKey(new byte[31]));
        }

        // RFC 8032, section 7.1, test 2.
        [Fact]
        public void Ed25519_MatchesTheRfc()
        {
            BouncyCastleEd25519 ed25519 = new();
            byte[] privateKey = Hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
            byte[] publicKey = Hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
            byte[] signature = Hex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
            Assert.Equal(publicKey, ed25519.GetPublicKey(privateKey).Ok());
            Assert.Equal(signature, ed25519.Sign(privateKey, [0x72]).Ok());
            Assert.True(ed25519.Verify(publicKey, [0x72], signature).Ok());
            Assert.False(ed25519.Verify(publicKey, [0x73], signature).Ok());
            Assert.True(ed25519.Verify(new byte[5], [0x72], signature).IsFailure);
        }

        // RFC 5869, appendix A.1 and A.3.
        [Fact]
        public void Hkdf_MatchesTheRfc()
        {
            using HkdfKeyDerivation hkdf = new();
            byte[] input = [.. Enumerable.Repeat((byte)0x0b, 22)];
            Assert.Equal(
                Hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
                hkdf.DeriveKey(input, Sequence(13), [.. Enumerable.Range(0xf0, 10).Select(i => (byte)i)], 42).Ok());
            Assert.Equal(
                Hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
                hkdf.DeriveKey(input, null, null, 42).Ok());
            hkdf.DeriveKey("password", Sequence(16), 1000, 32).Fails(CryptoErrorCode.InvalidArgument);
        }

        // RFC 7914, section 11.
        [Theory]
        [InlineData("passwd", "salt", 1, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")]
        [InlineData("Password", "NaCl", 80000, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")]
        public void Pbkdf2_MatchesTheRfc(string password, string salt, int iterations, string expected)
        {
            using Pbkdf2KeyDerivation pbkdf2 = new();
            Assert.Equal(Hex(expected), pbkdf2.DeriveKey(password, System.Text.Encoding.ASCII.GetBytes(salt), iterations, 64).Ok());
        }

        [Fact]
        public void InvalidKeys_AreRejected()
        {
            IKeyAgreement p384 = DotNetCryptoProvider.Instance.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384)!;
            using AsymmetricKeyPair pair = p384.GenerateKeyPair();
            byte[] offCurve = pair.PublicKey;
            offCurve[^1] ^= 1;
            Assert.ThrowsAny<CryptographicException>(() => p384.DeriveSharedSecret(pair.PrivateKey, offCurve));
            Assert.ThrowsAny<CryptographicException>(() => p384.DeriveSharedSecret(pair.PrivateKey, new byte[97]));
            Assert.ThrowsAny<CryptographicException>(() => p384.DeriveSharedSecret(pair.PrivateKey, []));
            ISignatureScheme ecdsa = DotNetCryptoProvider.Instance.GetSignature(SignatureAlgorithm.EcdsaP384)!;
            Assert.ThrowsAny<CryptographicException>(() => ecdsa.Verify(offCurve, [1], new byte[ecdsa.SignatureSize]));
            using ECDiffieHellman p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            Assert.ThrowsAny<CryptographicException>(() => p384.DeriveSharedSecret(p256.ExportPkcs8PrivateKey(), pair.PublicKey));

            foreach (IKeyEncapsulation kem in Implementations(provider => provider.GetKeyEncapsulation(KeyEncapsulationAlgorithm.MLKem1024)))
            {
                using AsymmetricKeyPair keys = kem.GenerateKeyPair();
                Assert.ThrowsAny<CryptographicException>(() => kem.Encapsulate(new byte[10], out _, out _));
                Assert.ThrowsAny<CryptographicException>(() => kem.Decapsulate(keys.PrivateKey, new byte[10]));
                Assert.ThrowsAny<CryptographicException>(() => kem.Decapsulate(new byte[10], new byte[kem.CiphertextSize]));

                // Coefficients above the modulus have to be rejected (FIPS 203, section 7.2).
                byte[] outOfRange = keys.PublicKey;
                outOfRange.AsSpan(0, 100).Fill(0xFF);
                Assert.ThrowsAny<CryptographicException>(() => kem.Encapsulate(outOfRange, out _, out _));
            }
        }

        private static T[] Implementations<T>(Func<ICryptoProvider, T?> select)
            where T : class
        {
            return [.. new ICryptoProvider[] { BouncyCastleCryptoProvider.Instance, DotNetCryptoProvider.Instance }.Select(select).OfType<T>()];
        }

        private static byte[] Sequence(int length)
        {
            return [.. Enumerable.Range(0, length).Select(i => (byte)i)];
        }

        private static byte[] Hex(string value)
        {
            return Convert.FromHexString(value);
        }

        private static string Hash(byte[] data)
        {
            return Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        }
    }
}
