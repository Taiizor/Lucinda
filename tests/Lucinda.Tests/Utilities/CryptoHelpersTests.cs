// <copyright file="CryptoHelpersTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Utilities;
using Xunit;

namespace Lucinda.Tests.Utilities
{
    public class CryptoHelpersTests
    {
        [Fact]
        public void ConstantTimeEquals_WithEqualArrays_ShouldReturnTrue()
        {
            // Arrange
            byte[] a = [1, 2, 3, 4, 5];
            byte[] b = [1, 2, 3, 4, 5];

            // Act
            bool result = CryptoHelpers.ConstantTimeEquals(a, b);

            // Assert
            Assert.True(result);
        }

        [Fact]
        public void ConstantTimeEquals_WithDifferentArrays_ShouldReturnFalse()
        {
            // Arrange
            byte[] a = [1, 2, 3, 4, 5];
            byte[] b = [1, 2, 3, 4, 6];

            // Act
            bool result = CryptoHelpers.ConstantTimeEquals(a, b);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void ConstantTimeEquals_WithDifferentLengths_ShouldReturnFalse()
        {
            // Arrange
            byte[] a = [1, 2, 3];
            byte[] b = [1, 2, 3, 4, 5];

            // Act
            bool result = CryptoHelpers.ConstantTimeEquals(a, b);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void ToHexString_AndFromHexString_ShouldRoundTrip()
        {
            // Arrange
            byte[] original = [0x00, 0xFF, 0xAB, 0xCD, 0x12];

            // Act
            string hex = CryptoHelpers.ToHexString(original);
            byte[] restored = CryptoHelpers.FromHexString(hex);

            // Assert
            Assert.Equal(original, restored);
        }

        [Fact]
        public void ToBase64_AndFromBase64_ShouldRoundTrip()
        {
            // Arrange
            byte[] original = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

            // Act
            string base64 = CryptoHelpers.ToBase64(original);
            byte[] restored = CryptoHelpers.FromBase64(base64);

            // Assert
            Assert.Equal(original, restored);
        }

        [Fact]
        public void GetUtf8Bytes_AndGetUtf8String_ShouldRoundTrip()
        {
            // Arrange
            string original = "Hello, World! 🌍";

            // Act
            byte[] bytes = CryptoHelpers.GetUtf8Bytes(original);
            string restored = CryptoHelpers.GetUtf8String(bytes);

            // Assert
            Assert.Equal(original, restored);
        }

        [Fact]
        public void Concatenate_ShouldCombineArrays()
        {
            // Arrange
            byte[] a = [1, 2, 3];
            byte[] b = [4, 5, 6];
            byte[] c = [7, 8, 9];

            // Act
            byte[] result = CryptoHelpers.Concatenate(a, b, c);

            // Assert
            Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, result);
        }

        [Fact]
        public void ComputeSha256_ShouldReturnCorrectHash()
        {
            // Arrange
            byte[] data = "Hello, World!"u8.ToArray();

            // Act
            byte[] hash = CryptoHelpers.ComputeSha256(data);

            // Assert
            Assert.Equal("DFFD6021BB2BD5B0AF676290809EC3A53191DD81C7F70A4B28688A362182986F", Convert.ToHexString(hash));
        }

        [Fact]
        public void ComputeSha384_ShouldReturnCorrectHash()
        {
            // Arrange
            byte[] data = "Hello, World!"u8.ToArray();

            // Act
            byte[] hash = CryptoHelpers.ComputeSha384(data);

            // Assert
            Assert.Equal("5485CC9B3365B4305DFB4E8337E0A598A574F8242BF17289E0DD6C20A3CD44A089DE16AB4AB308F63E44B1170EB5F515", Convert.ToHexString(hash));
        }

        [Fact]
        public void ComputeSha512_ShouldReturnCorrectHash()
        {
            // Arrange
            byte[] data = "Hello, World!"u8.ToArray();

            // Act
            byte[] hash = CryptoHelpers.ComputeSha512(data);

            // Assert
            Assert.Equal("374D794A95CDCFD8B35993185FEF9BA368F160D8DAF432D08BA9F1ED1E5ABE6CC69291E0FA2FE0006A52570EF18C19DEF4E617C33CE52EF0A6E5FBE318CB0387", Convert.ToHexString(hash));
        }

        [Fact]
        public void ComputeHmacSha256_ShouldReturnCorrectMac()
        {
            // Arrange
            byte[] key = "secret-key"u8.ToArray();
            byte[] data = "message to authenticate"u8.ToArray();

            // Act
            byte[] mac = CryptoHelpers.ComputeHmacSha256(key, data);

            // Assert
            Assert.Equal("79774090145C3F263969DF659B5706BAA1D03045D3F55002CF17DA54E788FC22", Convert.ToHexString(mac));
        }

        [Fact]
        public void ComputeHmacSha256_SameInputs_ShouldProduceSameMac()
        {
            // Arrange
            byte[] key = "secret-key"u8.ToArray();
            byte[] data = "message"u8.ToArray();

            // Act
            byte[] mac1 = CryptoHelpers.ComputeHmacSha256(key, data);
            byte[] mac2 = CryptoHelpers.ComputeHmacSha256(key, data);

            // Assert
            Assert.Equal(mac2, mac1);
        }

        [Fact]
        public void SecureClear_ShouldZeroOutArray()
        {
            // Arrange
            byte[] data = [1, 2, 3, 4, 5, 6, 7, 8];

            // Act
            CryptoHelpers.SecureClear(data);

            // Assert
            Assert.Equal(new byte[8], data);
        }
    }
}