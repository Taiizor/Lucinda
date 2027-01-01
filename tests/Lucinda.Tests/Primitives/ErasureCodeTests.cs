// <copyright file="ErasureCodeTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Internal;
using Xunit;

namespace Lucinda.Tests.Primitives
{
    public class ErasureCodeTests
    {
        [Theory]
        [InlineData(1568, 112, 14)]
        [InlineData(1184, 72, 17)]
        [InlineData(1088, 72, 16)]
        [InlineData(1, 72, 1)]
        [InlineData(145, 72, 3)]
        public void AnyChunks_RestoreTheData(int dataSize, int chunkSize, int expectedChunks)
        {
            Random random = new(dataSize);
            byte[] data = new byte[dataSize];
            random.NextBytes(data);
            Assert.Equal(expectedChunks, ErasureCode.RequiredChunks(dataSize, chunkSize));
            for (int round = 0; round < 30; round++)
            {
                // Low numbers contain the data itself, and high ones are computed.
                int range = round % 3 == 0 ? expectedChunks : round % 3 == 1 ? 3 * expectedChunks : ErasureCode.MaxChunks;
                HashSet<ushort> numbers = [];
                while (numbers.Count < expectedChunks)
                {
                    numbers.Add((ushort)random.Next(range));
                }

                (ushort, byte[])[] chunks = [.. numbers.Select(number => (number, ErasureCode.Encode(data, chunkSize, number)))];
                Assert.Equal(data, ErasureCode.Decode(chunks, dataSize, chunkSize));
            }
        }

        [Fact]
        public void FirstChunks_AreTheDataItself()
        {
            byte[] data = [.. Enumerable.Range(0, 100).Select(i => (byte)i)];
            Assert.Equal(data[..40], ErasureCode.Encode(data, 40, 0));
            Assert.Equal([.. data[80..], .. new byte[20]], ErasureCode.Encode(data, 40, 2));
        }

        /// <summary>With two chunks the polynomial is a line: f(x) = d0 + (d0 + d1) x, where addition is exclusive or.</summary>
        [Fact]
        public void ComputedChunks_MatchTheFormula()
        {
            byte[] chunk = ErasureCode.Encode([0x12, 0x34, 0xAB, 0xCD], 2, 2);

            // 0x1234 ^ (0x1234 ^ 0xABCD) * 2, reduced by x^16 + x^12 + x^3 + x + 1.
            int product = (0x1234 ^ 0xABCD) << 1;
            product = (product & 0x10000) != 0 ? product ^ 0x1100B : product;
            Assert.Equal([(byte)((0x1234 ^ product) >> 8), (byte)(0x1234 ^ product)], chunk);
        }

        [Fact]
        public void WrongChunks_AreRejected()
        {
            byte[] data = new byte[200];
            (ushort, byte[]) first = (0, ErasureCode.Encode(data, 72, 0));
            (ushort, byte[]) second = (7, ErasureCode.Encode(data, 72, 7));
            Assert.Throws<ProtocolException>(() => ErasureCode.Decode([first, second], 200, 72));
            Assert.Throws<ProtocolException>(() => ErasureCode.Decode([first, second, second], 200, 72));
            Assert.Throws<ProtocolException>(() => ErasureCode.Decode([first, second, (9, new byte[70])], 200, 72));
        }
    }
}
