// <copyright file="LegacyAssetTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyDerivation;
using Lucinda.Symmetric;
using Lucinda.Utilities;
using System;
using System.Linq;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Legacy
{
    /// <summary>
    /// Version 1 gave other results on .NET Framework and .NET Standard than on modern .NET. The expected values are fixed here, so
    /// that every platform has to produce the same ones.
    /// </summary>
    public class LegacyAssetTests
    {
        // Version 1 used SHA-1 on .NET Framework and .NET Standard 2.0, and still called it SHA-256. Vector from RFC 7914, section 11.
        [Fact]
        public void Pbkdf2_UsesSha256()
        {
            using Pbkdf2KeyDerivation pbkdf2 = new();
            Assert.Equal("PBKDF2-SHA256", pbkdf2.AlgorithmName);
            Assert.Equal(
                "55AC046E56E3089FEC1691C22544B605F94185216DDE0465E68B9D57C20DACBC49CA9CCCF179B645991664B39D77EF317C71B845B1E30BD509112041D3A19783",
                CryptoHelpers.ToHexString(pbkdf2.DeriveKey("passwd", Encoding.ASCII.GetBytes("salt"), 1, 64).Value));
            Assert.Equal(
                "05299649FDDDEE1583E386857260903DA7B25C82C062C38E9AF35D8F4F4DF51B6DE4DE38E71ED6A8",
                CryptoHelpers.ToHexString(pbkdf2.DeriveKey("pw", new byte[16], 1000, 40).Value));
        }

        // RFC 5869, appendix A.1.
        [Fact]
        public void Hkdf_MatchesTheRfc()
        {
            using HkdfKeyDerivation hkdf = new();
            byte[] key = hkdf.DeriveKey(
                Enumerable.Repeat((byte)0x0b, 22).ToArray(),
                Enumerable.Range(0, 13).Select(i => (byte)i).ToArray(),
                Enumerable.Range(0xf0, 10).Select(i => (byte)i).ToArray(),
                42).Value;
            Assert.Equal("3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865", CryptoHelpers.ToHexString(key));
        }

        // Encrypted on .NET 11.
        [Fact]
        public void AesCbc_ReadsDataOfModernDotNet()
        {
            using AesCbcEncryption aes = new(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());
            byte[] encrypted = CryptoHelpers.FromHexString("CDD0A59E29A0238D7C58866BD05FFE1AB2F3F6EB84FE7419184790E0EE87117BB1E8D2BB8E28DA1B715CEEE1A2AD6598D0CB19CBA468E519F6D514E683E11216");
            CryptoResult<byte[]> result = aes.Decrypt(encrypted, new byte[] { 1, 2, 3 });
            Assert.True(result.IsSuccess);
            Assert.Equal("Lucinda", Encoding.UTF8.GetString(result.Value));
            Assert.Equal(CryptoErrorCode.AuthenticationFailed, aes.Decrypt(encrypted).ErrorCode);
            Assert.Equal(new byte[] { 5 }, aes.Decrypt(aes.Encrypt(new byte[] { 5 }).Value).Value);
        }

        // Version 1 encrypted with AES-CBC and HMAC under the name AES-GCM.
        [Fact]
        public void AesGcm_IsRealOrReportsThatItIsMissing()
        {
            using AesGcmEncryption aes = new(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());
            byte[] encrypted = CryptoHelpers.FromHexString("26CA6717EB507EDB14A71C72E3E8E0B6784609CBACCA23EFF6EE2A37B302E93A7A9052");
            CryptoResult<byte[]> result = aes.Decrypt(encrypted, new byte[] { 1, 2, 3 });
#if ASSET_NETSTANDARD2_0
            Assert.Equal(CryptoErrorCode.AlgorithmUnavailable, result.ErrorCode);
            Assert.Equal(CryptoErrorCode.AlgorithmUnavailable, aes.Encrypt(new byte[1]).ErrorCode);
#else
            Assert.True(result.IsSuccess);
            Assert.Equal("Lucinda", Encoding.UTF8.GetString(result.Value));
            Assert.Equal(12 + 16 + 5, aes.Encrypt(new byte[5]).Value.Length);
            Assert.Equal(CryptoErrorCode.AuthenticationFailed, aes.Decrypt(encrypted).ErrorCode);
#endif
        }

        [Fact]
        public void SecureRandom_StaysInRange()
        {
            for (int i = 0; i < 2000; i++)
            {
                Assert.InRange(SecureRandom.GetInt32(), 0, int.MaxValue);
                Assert.InRange(SecureRandom.GetInt32(-3, 4), -3, 3);
                Assert.InRange(SecureRandom.GetInt32(int.MinValue, int.MaxValue), int.MinValue, int.MaxValue - 1);
            }
        }
    }
}
