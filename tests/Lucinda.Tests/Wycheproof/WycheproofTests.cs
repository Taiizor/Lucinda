// <copyright file="WycheproofTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Asymmetric;
using Lucinda.BouncyCastle;
using Lucinda.KeyDerivation;
using Lucinda.Providers;
using Lucinda.Signatures;
using Lucinda.Symmetric;
using Lucinda.Utilities;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Lucinda.Tests.Wycheproof
{
    /// <summary>
    /// The test vectors of Project Wycheproof, which contain the mistakes that cryptographic libraries have made. The files are created by update.py.
    /// </summary>
    public class WycheproofTests
    {
        /// <summary>The implementations of .NET, where the platform has them, and of BouncyCastle.</summary>
        private static readonly ICryptoProvider[] Providers = [DotNetCryptoProvider.Instance, BouncyCastleCryptoProvider.Instance];

        [Fact]
        public void EcdhP384()
        {
            byte[] point = new byte[49];
            Run("ecdh_secp384r1_ecpoint", 700, [.. Find(provider => provider.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384)), P384.Agreement], (agreement, vector) =>
            {
                byte[] publicKey = vector.Bytes("public");
                if (publicKey.Length == 97 && publicKey[0] == 4)
                {
                    if (vector.Result == "invalid")
                    {
                        // Lucinda only uses compressed points, and without the y-coordinate another point remains.
                        return null;
                    }

                    publicKey = [(byte)(2 + (publicKey[^1] & 1)), .. publicKey[1..49]];
                }

                byte[] expected = SHA384.HashData(vector.Bytes("shared"));
                return Accepts(() => agreement.DeriveSharedSecret(PrivateKey(vector.Bytes("private")), publicKey).AsSpan().SequenceEqual(expected));
            });
        }

        [Fact]
        public void EcdsaP384()
        {
            Run("ecdsa_secp384r1_sha384_p1363", 250, [.. Find(provider => provider.GetSignature(SignatureAlgorithm.EcdsaP384)), P384.Signature], (scheme, vector) =>
            {
                byte[] publicKey = SubjectPublicKeyInfo.GetInstance(vector.GroupBytes("publicKeyDer")).PublicKey.GetBytes();
                byte[] compressed = [(byte)(2 + (publicKey[^1] & 1)), .. publicKey[1..49]];
                return Accepts(() => scheme.Verify(compressed, vector.Bytes("msg"), vector.Bytes("sig")));
            });
        }

        [Fact]
        public void X25519()
        {
            Run("x25519", 500, Find(provider => provider.GetKeyAgreement(KeyAgreementAlgorithm.X25519)), (agreement, vector) =>
                Accepts(() => agreement.DeriveSharedSecret(vector.Bytes("private"), vector.Bytes("public")).AsSpan().SequenceEqual(vector.Bytes("shared"))));
        }

        [Fact]
        public void Ed25519()
        {
            Run("ed25519", 200, Find(provider => provider.GetSignature(SignatureAlgorithm.Ed25519)), (scheme, vector) =>
                Accepts(() => scheme.Verify(SubjectPublicKeyInfo.GetInstance(vector.GroupBytes("publicKeyDer")).PublicKey.GetBytes(), vector.Bytes("msg"), vector.Bytes("sig"))));
        }

        [Theory]
        [InlineData("mlkem_768", KeyEncapsulationAlgorithm.MLKem768)]
        [InlineData("mlkem_1024", KeyEncapsulationAlgorithm.MLKem1024)]
        public void MLKem(string file, KeyEncapsulationAlgorithm algorithm)
        {
            Run(file, 5, Find(provider => provider.GetKeyEncapsulation(algorithm)), (kem, vector) =>
                Accepts(() => kem.Decapsulate(vector.Bytes("seed"), vector.Bytes("c")).AsSpan().SequenceEqual(vector.Bytes("K"))));

            // Encapsulation is random, so this is only about the keys that it has to reject.
            Run($"{file}_encaps", 5, Find(provider => provider.GetKeyEncapsulation(algorithm)), (kem, vector) => Accepts(() =>
            {
                kem.Encapsulate(vector.Bytes("ek"), out _, out _);
                return true;
            }));
        }

        [Theory]
        [InlineData("mldsa_65_verify", SignatureAlgorithm.MLDsa65)]
        [InlineData("mldsa_87_verify", SignatureAlgorithm.MLDsa87)]
        public void MLDsa(string file, SignatureAlgorithm algorithm)
        {
            Run(file, 20, Find(provider => provider.GetSignature(algorithm)), (scheme, vector) =>
                vector.Bytes("ctx").Length > 0
                    ? null // Lucinda does not use a context.
                    : Accepts(() => scheme.Verify(vector.GroupBytes("publicKey"), vector.Bytes("msg"), vector.Bytes("sig"))));
        }

        [Fact]
        public void AesCbc()
        {
            Run("aes_cbc_pkcs5", 200, Find(provider => provider.GetAesCbc()), (cipher, vector) => Accepts(() =>
            {
                byte[] plaintext = cipher.Decrypt(vector.Bytes("key"), vector.Bytes("iv"), vector.Bytes("ct"));
                return plaintext.AsSpan().SequenceEqual(vector.Bytes("msg"))
                    && cipher.Encrypt(vector.Bytes("key"), vector.Bytes("iv"), plaintext).AsSpan().SequenceEqual(vector.Bytes("ct"));
            }));
        }

        [Theory]
        [InlineData("hmac_sha256")]
        [InlineData("hmac_sha512")]
        public void Hmac(string file)
        {
            Run<Func<byte[], byte[], byte[]>>(file, 170, [file == "hmac_sha256" ? CryptoHelpers.ComputeHmacSha256 : CryptoHelpers.ComputeHmacSha512], (hmac, vector) =>
                hmac(vector.Bytes("key"), vector.Bytes("msg")).AsSpan(0, vector.Bytes("tag").Length).SequenceEqual(vector.Bytes("tag")));
        }

        [Theory]
        [InlineData("hkdf_sha256")]
        [InlineData("hkdf_sha512")]
        public void Hkdf(string file)
        {
            using HkdfKeyDerivation hkdf = new(file == "hkdf_sha256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512);
            Run(file, 80, [hkdf], (derivation, vector) =>
                derivation.DeriveKey(vector.Bytes("ikm"), vector.Bytes("salt"), vector.Bytes("info"), vector.Number("size")) is { IsSuccess: true } key
                && key.Value.AsSpan().SequenceEqual(vector.Bytes("okm")));
        }

        [Theory]
        [InlineData("pbkdf2_hmacsha256")]
        [InlineData("pbkdf2_hmacsha512")]
        public void Pbkdf2(string file)
        {
            using Pbkdf2KeyDerivation pbkdf2 = new(file == "pbkdf2_hmacsha256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512);
            Run(file, 20, [pbkdf2], (derivation, vector) =>
            {
                // Lucinda takes the password as a text, which cannot be empty.
                byte[] password = vector.Bytes("password");
                string text = Encoding.UTF8.GetString(password);
                return password.Length == 0 || vector.Bytes("salt").Length == 0 || !Encoding.UTF8.GetBytes(text).AsSpan().SequenceEqual(password)
                    ? null
                    : derivation.DeriveKey(text, vector.Bytes("salt"), vector.Number("iterationCount"), vector.Number("dkLen")).Ok().AsSpan().SequenceEqual(vector.Bytes("dk"));
            });
        }

        [Fact]
        public void AesGcm()
        {
            Assert.SkipWhen(OperatingSystem.IsBrowser(), "The browser has no AES-GCM for .NET.");
            Run("aes_gcm", 100, [true], (_, vector) =>
            {
                if (vector.Bytes("iv").Length != 12 || vector.Bytes("tag").Length != 16)
                {
                    return null;
                }

                using AesGcmEncryption cipher = new(vector.Bytes("key"));
                return cipher.Decrypt([.. vector.Bytes("iv"), .. vector.Bytes("tag"), .. vector.Bytes("ct")], vector.Bytes("aad")) is { IsSuccess: true } plaintext
                    && plaintext.Value.AsSpan().SequenceEqual(vector.Bytes("msg"));
            });
        }

        [Fact]
        public void Rsa()
        {
            Assert.SkipWhen(OperatingSystem.IsBrowser(), "The browser has no RSA for .NET.");
            Run("rsa_oaep_2048_sha256_mgf1sha256", 20, [true], (_, vector) =>
            {
                if (vector.Bytes("label").Length > 0)
                {
                    return null;
                }

                using RSA key = RSA.Create();
                key.ImportPkcs8PrivateKey(vector.GroupBytes("privateKeyPkcs8"), out int _);
                using RsaEncryption rsa = new(key);
                return rsa.Decrypt(vector.Bytes("ct")) is { IsSuccess: true } plaintext && plaintext.Value.AsSpan().SequenceEqual(vector.Bytes("msg"));
            });
            Run("rsa_pss_2048_sha256_mgf1_32", 100, [true], (_, vector) =>
            {
                using RSA key = RSA.Create();
                key.ImportSubjectPublicKeyInfo(vector.GroupBytes("publicKeyDer"), out int _);
                using RsaSignature rsa = new(key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                return rsa.Verify(vector.Bytes("msg"), vector.Bytes("sig")) is { IsSuccess: true, Value: true };
            });
        }

        private static T[] Find<T>(Func<ICryptoProvider, T?> find)
            where T : class
        {
            return [.. Providers.Select(find).OfType<T>()];
        }

        private static bool Accepts(Func<bool> action)
        {
            try
            {
                return action();
            }
            catch (Exception ex) when (ex is CryptographicException or Lucinda.Internal.ProtocolException)
            {
                return false;
            }
        }

        /// <summary>Compares what an implementation accepts with what it should accept.</summary>
        /// <param name="file">The name of the file.</param>
        /// <param name="minimum">The number of vectors that must be used. It notices when the test does nothing.</param>
        /// <param name="implementations">The implementations.</param>
        /// <param name="accepts">Tells whether the implementation accepts a vector, or <c>null</c> when Lucinda cannot express it.</param>
        private static void Run<T>(string file, int minimum, T[] implementations, Func<T, Vector, bool?> accepts)
        {
            using Stream stream = typeof(WycheproofTests).Assembly.GetManifestResourceStream($"Wycheproof/{file}.json")!;
            using GZipStream content = new(stream, CompressionMode.Decompress);
            using JsonDocument document = JsonDocument.Parse(content);
            Assert.NotEmpty(implementations);
            List<string> problems = [];
            foreach (T implementation in implementations)
            {
                int used = 0;
                foreach (JsonElement group in document.RootElement.EnumerateArray())
                {
                    foreach (JsonElement test in group.GetProperty("tests").EnumerateArray())
                    {
                        Vector vector = new(group, test);
                        bool? accepted;
                        try
                        {
                            accepted = accepts(implementation, vector);
                        }
                        catch (Exception ex)
                        {
                            problems.Add($"{implementation}: {vector}: {ex}");
                            continue;
                        }

                        if (accepted != null)
                        {
                            used++;

                            // "acceptable" means that libraries may differ, for example for keys with a low order.
                            if (vector.Result != "acceptable" && accepted != (vector.Result == "valid"))
                            {
                                problems.Add($"{implementation}: {vector}: {(accepted.Value ? "accepted" : "rejected")}");
                            }
                        }
                    }
                }

                Assert.True(used >= minimum, $"Only {used} vectors were used.");
            }

            Assert.True(problems.Count == 0, $"{problems.Count} problems in {file}:\n{string.Join('\n', problems.Take(10))}");
        }

        /// <summary>Lucinda keeps private keys in PKCS #8, and Wycheproof has only the number.</summary>
        private static byte[] PrivateKey(byte[] number)
        {
            Org.BouncyCastle.Math.BigInteger d = new(1, number);
            X9ECParameters curve = SecNamedCurves.GetByOid(SecObjectIdentifiers.SecP384r1);
            byte[] publicKey = curve.G.Multiply(d).GetEncoded(false);
            return new PrivateKeyInfo(
                new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, SecObjectIdentifiers.SecP384r1),
                new ECPrivateKeyStructure(384, d, new DerBitString(publicKey), null)).GetDerEncoded();
        }

        private sealed class Vector(JsonElement group, JsonElement test)
        {
            public string Result => test.GetProperty("result").GetString()!;

            public byte[] Bytes(string name)
            {
                return test.TryGetProperty(name, out JsonElement value) ? Convert.FromHexString(value.GetString()!) : [];
            }

            public byte[] GroupBytes(string name)
            {
                return Convert.FromHexString(group.GetProperty(name).GetString()!);
            }

            public int Number(string name)
            {
                return test.GetProperty(name).GetInt32();
            }

            public override string ToString()
            {
                string comment = test.TryGetProperty("comment", out JsonElement value) ? value.GetString()! : string.Empty;
                return $"vector {test.GetProperty("tcId")} ({Result}: {comment} {test.GetProperty("flags")})";
            }
        }
    }
}
