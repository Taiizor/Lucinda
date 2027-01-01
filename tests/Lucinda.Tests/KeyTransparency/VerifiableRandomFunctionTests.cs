// <copyright file="VerifiableRandomFunctionTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using System.Numerics;
using System.Security.Cryptography;
using Xunit;

namespace Lucinda.Tests.KeyTransparency
{
    public class VerifiableRandomFunctionTests
    {
        public static readonly TheoryData<TransparencyCipherSuite> Suites = [TransparencyCipherSuite.P256, TransparencyCipherSuite.Ed25519];

        /// <summary>RFC 9381, appendices B.1 and B.3</summary>
        [Theory]
        [InlineData(TransparencyCipherSuite.P256, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6", "73616d706c65", "035b5c726e8c0e2c488a107c600578ee75cb702343c153cb1eb8dec77f4b5071b4a53f0a46f018bc2c56e58d383f2305e0975972c26feea0eb122fe7893c15af376b33edf7de17c6ea056d4d82de6bc02f", "a3ad7b0ef73d8fc6655053ea22f9bede8c743f08bbed3d38821f0e16474b505e")]
        [InlineData(TransparencyCipherSuite.P256, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6", "74657374", "034dac60aba508ba0c01aa9be80377ebd7562c4a52d74722e0abae7dc3080ddb56c19e067b15a8a8174905b13617804534214f935b94c2287f797e393eb0816969d864f37625b443f30f1a5a33f2b3c854", "a284f94ceec2ff4b3794629da7cbafa49121972671b466cab4ce170aa365f26d")]
        [InlineData(TransparencyCipherSuite.P256, "2ca1411a41b17b24cc8c3b089cfd033f1920202a6c0de8abb97df1498d50d2c8", "03596375e6ce57e0f20294fc46bdfcfd19a39f8161b58695b3ec5b3d16427c274d", "4578616d706c65207573696e67204543445341206b65792066726f6d20417070656e646978204c2e342e32206f6620414e53492e58392d36322d32303035", "03d03398bf53aa23831d7d1b2937e005fb0062cbefa06796579f2a1fc7e7b8c667d091c00b0f5c3619d10ecea44363b5a599cadc5b2957e223fec62e81f7b4825fc799a771a3d7334b9186bdbee87316b1", "90871e06da5caa39a3c61578ebb844de8635e27ac0b13e829997d0d95dd98c19")]
        [InlineData(TransparencyCipherSuite.Ed25519, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805", "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae")]
        [InlineData(TransparencyCipherSuite.Ed25519, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02", "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848a0bef4553a41befc57663b56373a5031")]
        [InlineData(TransparencyCipherSuite.Ed25519, "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e", "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c452118fec1219202a0edcf038bb6373241578be7217ba85a2687f7a0310b2df19f")]
        public void Prove_AndVerify_MatchRfc9381(TransparencyCipherSuite suite, string privateKey, string publicKey, string input, string proof, string output)
        {
            VerifiableRandomFunction vrf = SuiteAlgorithms.Get(suite)!.Vrf;

            Assert.Equal(publicKey, Hex(vrf.GetPublicKey(Convert.FromHexString(privateKey))));
            Assert.Equal(proof, Hex(vrf.Prove(Convert.FromHexString(privateKey), Convert.FromHexString(input))));
            Assert.Equal(output, Hex(vrf.Verify(Convert.FromHexString(publicKey), Convert.FromHexString(input), Convert.FromHexString(proof))));
        }

        [Theory]
        [MemberData(nameof(Suites))]
        public void Verify_WithAnyChangedByte_Fails(TransparencyCipherSuite suite)
        {
            VerifiableRandomFunction vrf = SuiteAlgorithms.Get(suite)!.Vrf;
            byte[] privateKey = SuiteAlgorithms.GeneratePrivateKey(vrf.GetPublicKey);
            byte[] publicKey = vrf.GetPublicKey(privateKey);
            byte[] input = RandomNumberGenerator.GetBytes(20);
            byte[] proof = vrf.Prove(privateKey, input);
            Assert.Equal(vrf.ProofSize, proof.Length);
            Assert.Equal(vrf.PublicKeySize, publicKey.Length);
            vrf.Verify(publicKey, input, proof);

            for (int i = 0; i < proof.Length; i++)
            {
                byte[] changed = [.. proof];
                changed[i] ^= 1;
                Assert.Throws<TransparencyException>(() => vrf.Verify(publicKey, input, changed));
            }

            Assert.Throws<TransparencyException>(() => vrf.Verify(publicKey, [.. input, 0], proof));
            Assert.Throws<TransparencyException>(() => vrf.Verify(publicKey, input, [.. proof, 0]));
            Assert.Throws<TransparencyException>(() => vrf.Verify(publicKey, input, proof[1..]));
            Assert.Throws<TransparencyException>(() => vrf.Verify(vrf.GetPublicKey(SuiteAlgorithms.GeneratePrivateKey(vrf.GetPublicKey)), input, proof));
        }

        /// <summary>A scalar plus the order of the curve gives the same points, so that a proof would have a second form.</summary>
        [Fact]
        public void Verify_WithAScalarThatIsNotReduced_Fails()
        {
            byte[] privateKey = RandomNumberGenerator.GetBytes(32);
            byte[] publicKey = Edwards25519Vrf.Instance.GetPublicKey(privateKey);
            byte[] proof = Edwards25519Vrf.Instance.Prove(privateKey, [1]);
            byte[] changed = [.. proof[..48], .. EdwardsModel.EncodeInteger(EdwardsModel.DecodeInteger(proof[48..]) + EdwardsModel.Order)];

            Edwards25519Vrf.Instance.Verify(publicKey, [1], proof);
            Assert.Throws<TransparencyException>(() => Edwards25519Vrf.Instance.Verify(publicKey, [1], changed));
        }

        [Theory]
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000")] // order 4
        [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // neutral
        [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")] // order 8
        [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")] // order 8
        [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // order 2
        [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // 0, not reduced
        [InlineData("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // 1, not reduced
        [InlineData("0200000000000000000000000000000000000000000000000000000000000000")] // not on the curve
        [InlineData("00")]
        public void ValidatePublicKey_OfEdwards25519_RejectsWeakAndInvalidKeys(string publicKey)
        {
            byte[] key = Convert.FromHexString(publicKey);
            Assert.Throws<TransparencyException>(() => Edwards25519Vrf.Instance.ValidatePublicKey(key));
            key[^1] |= 0x80;
            Assert.Throws<TransparencyException>(() => Edwards25519Vrf.Instance.ValidatePublicKey(key));
        }

        /// <summary>RFC 8032, section 5.1.3: there is no negative zero.</summary>
        [Fact]
        public void Point_WithANegativeZero_IsRejected()
        {
            byte[] proof = new byte[80];
            proof[0] = 1;
            Assert.Equal(64, Edwards25519Vrf.Instance.GetOutput(proof).Length);
            proof[31] = 0x80;
            Assert.Throws<TransparencyException>(() => Edwards25519Vrf.Instance.GetOutput(proof));
        }

        [Theory]
        [InlineData("00")] // infinity
        [InlineData("000000000000000000000000000000000000000000000000000000000000000000")]
        [InlineData("020000000000000000000000000000000000000000000000000000000000000001")] // not on the curve
        [InlineData("02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")] // not reduced
        [InlineData("0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")] // not compressed
        public void ValidatePublicKey_OfP256_RejectsInvalidKeys(string publicKey)
        {
            Assert.Throws<TransparencyException>(() => P256Vrf.Instance.ValidatePublicKey(Convert.FromHexString(publicKey)));
        }

        /// <summary>
        /// The owner of the private key can add a point of a small order to Gamma, and then find a valid proof. This is allowed, but must not lead to another output: a log could
        /// otherwise store two different keys for the same name.
        /// </summary>
        [Theory]
        [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 2)]
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000", 4)]
        [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 8)]
        public void Verify_OfAProofWithAPointOfSmallOrder_GivesTheSameOutput(string smallPoint, int smallOrder)
        {
            byte[] privateKey = RandomNumberGenerator.GetBytes(32);
            byte[] publicKey = Edwards25519Vrf.Instance.GetPublicKey(privateKey);
            byte[] proof = Edwards25519Vrf.Instance.Prove(privateKey, [1]);
            byte[] output = Edwards25519Vrf.Instance.Verify(publicKey, [1], proof);

            // H is found from the honest proof: Gamma = x H.
            byte[] hash = SHA512.HashData(privateKey)[..32];
            hash[0] &= 0xF8;
            hash[31] = (byte)((hash[31] & 0x7F) | 0x40);
            BigInteger x = EdwardsModel.DecodeInteger(hash);
            EdwardsModel gamma = EdwardsModel.Decode(proof[..32]);
            EdwardsModel h = gamma.Multiply(BigInteger.ModPow(x, EdwardsModel.Order - 2, EdwardsModel.Order));
            Assert.Equal(publicKey, EdwardsModel.Base.Multiply(x).Encode());

            byte[] hostile = gamma.Add(EdwardsModel.Decode(Convert.FromHexString(smallPoint))).Encode();
            Assert.NotEqual(proof[..32], hostile);
            for (int k = 1; ; k++)
            {
                byte[] challenge = SHA512.HashData(
                    [3, 2, .. publicKey, .. h.Encode(), .. hostile, .. EdwardsModel.Base.Multiply(k).Encode(), .. h.Multiply(k).Encode(), 0])[..16];
                BigInteger c = EdwardsModel.DecodeInteger(challenge);
                byte[] changed = [.. hostile, .. challenge, .. EdwardsModel.EncodeInteger((k + (c * x)) % EdwardsModel.Order)];
                if (c % smallOrder == 0)
                {
                    Assert.Equal(output, Edwards25519Vrf.Instance.Verify(publicKey, [1], changed));
                    break;
                }

                Assert.Throws<TransparencyException>(() => Edwards25519Vrf.Instance.Verify(publicKey, [1], changed));
            }
        }

        [Theory]
        [MemberData(nameof(Suites))]
        public void Signature_IsValid_OnlyForItsMessageAndKey(TransparencyCipherSuite suite)
        {
            LogSignature signature = SuiteAlgorithms.Get(suite)!.Signature;
            byte[] privateKey = SuiteAlgorithms.GeneratePrivateKey(signature.GetPublicKey);
            byte[] publicKey = signature.GetPublicKey(privateKey);
            byte[] message = RandomNumberGenerator.GetBytes(50);
            byte[] signed = signature.Sign(privateKey, message);

            Assert.Equal(64, signed.Length);
            Assert.Equal(suite == TransparencyCipherSuite.P256 ? 65 : 32, publicKey.Length);
            Assert.True(signature.Verify(publicKey, message, signed));
            Assert.False(signature.Verify(publicKey, [.. message, 0], signed));
            Assert.False(signature.Verify(signature.GetPublicKey(SuiteAlgorithms.GeneratePrivateKey(signature.GetPublicKey)), message, signed));
            Assert.False(signature.Verify(publicKey, message, signed[1..]));
            Assert.False(signature.Verify(publicKey[1..], message, signed));
            Assert.False(signature.Verify(new byte[publicKey.Length], message, signed));
            signed[40] ^= 1;
            Assert.False(signature.Verify(publicKey, message, signed));
        }

        /// <summary>RFC 6979, appendix A.2.5, and RFC 8032, section 7.1</summary>
        [Theory]
        [InlineData(TransparencyCipherSuite.P256, "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299", "73616d706c65", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")]
        [InlineData(TransparencyCipherSuite.Ed25519, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
        public void Signature_MatchesPublishedVector(TransparencyCipherSuite suite, string publicKey, string message, string signature)
        {
            Assert.True(SuiteAlgorithms.Get(suite)!.Signature.Verify(Convert.FromHexString(publicKey), Convert.FromHexString(message), Convert.FromHexString(signature)));
        }

        private static string Hex(byte[] data)
        {
            return Convert.ToHexString(data).ToLowerInvariant();
        }
    }

    /// <summary>A second implementation of edwards25519, directly after RFC 8032, section 5.1.4.</summary>
    internal sealed class EdwardsModel
    {
        private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger D = Mod(-121665 * Invert(121666));
        private readonly BigInteger _x;
        private readonly BigInteger _y;
        private readonly BigInteger _z;
        private readonly BigInteger _t;

        private EdwardsModel(BigInteger x, BigInteger y, BigInteger z, BigInteger t)
        {
            _x = Mod(x);
            _y = Mod(y);
            _z = Mod(z);
            _t = Mod(t);
        }

        public static BigInteger Order { get; } = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493", System.Globalization.CultureInfo.InvariantCulture);

        public static EdwardsModel Base { get; } = Decode(Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666"));

        public static BigInteger DecodeInteger(byte[] data)
        {
            return new BigInteger(data, isUnsigned: true);
        }

        public static byte[] EncodeInteger(BigInteger value)
        {
            byte[] data = new byte[32];
            value.ToByteArray(isUnsigned: true).CopyTo(data, 0);
            return data;
        }

        public static EdwardsModel Decode(byte[] data)
        {
            BigInteger y = DecodeInteger([.. data[..31], (byte)(data[31] & 0x7F)]);
            BigInteger square = Mod(((y * y) - 1) * Invert((D * y * y) + 1));
            BigInteger x = BigInteger.ModPow(square, (P + 3) / 8, P);
            if (Mod((x * x) - square) != 0)
            {
                x = Mod(x * BigInteger.ModPow(2, (P - 1) / 4, P));
            }

            Assert.Equal(square, Mod(x * x));
            x = x.IsEven == (data[31] >> 7 == 0) ? x : P - x;
            return new EdwardsModel(x, y, 1, x * y);
        }

        public byte[] Encode()
        {
            BigInteger inverse = Invert(_z);
            byte[] data = EncodeInteger(Mod(_y * inverse));
            data[31] |= (byte)(Mod(_x * inverse).IsEven ? 0 : 0x80);
            return data;
        }

        public EdwardsModel Add(EdwardsModel other)
        {
            BigInteger a = (_y - _x) * (other._y - other._x);
            BigInteger b = (_y + _x) * (other._y + other._x);
            BigInteger c = 2 * D * Mod(_t * other._t);
            BigInteger d = 2 * _z * other._z;
            return new EdwardsModel(Mod(b - a) * Mod(d - c), Mod(d + c) * Mod(b + a), Mod(d - c) * Mod(d + c), Mod(b - a) * Mod(b + a));
        }

        public EdwardsModel Multiply(BigInteger scalar)
        {
            EdwardsModel result = new(0, 1, 1, 0);
            for (EdwardsModel power = this; scalar != 0; scalar >>= 1, power = power.Add(power))
            {
                result = scalar.IsEven ? result : result.Add(power);
            }

            return result;
        }

        private static BigInteger Mod(BigInteger value)
        {
            BigInteger result = value % P;
            return result.Sign < 0 ? result + P : result;
        }

        private static BigInteger Invert(BigInteger value)
        {
            return BigInteger.ModPow(Mod(value), P - 2, P);
        }
    }
}
