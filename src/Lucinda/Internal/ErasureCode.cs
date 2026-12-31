// <copyright file="ErasureCode.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;

namespace Lucinda.Internal
{
    /// <summary>
    /// A systematic Reed-Solomon code over GF(2^16), as the ML-KEM Braid specification recommends for sending large values in small
    /// chunks. The first chunks are the data itself. Any chunks with different numbers restore the data, as soon as there are enough of them.
    /// </summary>
    /// <remarks>
    /// The two-byte symbols at the same place in every chunk are the values of one polynomial at the numbers of the chunks. The code only
    /// repairs losses. It neither detects nor corrects changes, which is up to the authentication of the messages. The values are not
    /// secret, so the arithmetic does not have to run in constant time.
    /// </remarks>
    internal static class ErasureCode
    {
        /// <summary>The number of different chunks.</summary>
        public const int MaxChunks = 65536;

        // x^16 + x^12 + x^3 + x + 1
        private const int Polynomial = 0x1100B;

        /// <summary>Returns the number of chunks that are necessary to restore the data.</summary>
        public static int RequiredChunks(int dataSize, int chunkSize)
        {
            return (dataSize + chunkSize - 1) / chunkSize;
        }

        /// <summary>Computes one chunk.</summary>
        /// <param name="data">The data.</param>
        /// <param name="chunkSize">The size of a chunk, which has to be even.</param>
        /// <param name="number">The number of the chunk.</param>
        /// <returns>The chunk.</returns>
        public static byte[] Encode(byte[] data, int chunkSize, ushort number)
        {
            int count = RequiredChunks(data.Length, chunkSize);
            byte[] chunk = new byte[chunkSize];
            if (number < count)
            {
                Copy(data, number * chunkSize, chunk);
                return chunk;
            }

            ushort[] numbers = new ushort[count];
            byte[][] chunks = new byte[count][];
            for (int i = 0; i < count; i++)
            {
                numbers[i] = (ushort)i;
                chunks[i] = new byte[chunkSize];
                Copy(data, i * chunkSize, chunks[i]);
            }

            Interpolate(numbers, chunks, number, chunk);
            return chunk;
        }

        /// <summary>Restores the data from chunks with different numbers.</summary>
        /// <param name="chunks">The chunks with their numbers, exactly as many as <see cref="RequiredChunks"/> tells.</param>
        /// <param name="dataSize">The size of the data.</param>
        /// <param name="chunkSize">The size of a chunk.</param>
        /// <returns>The data.</returns>
        public static byte[] Decode(IReadOnlyList<(ushort Number, byte[] Data)> chunks, int dataSize, int chunkSize)
        {
            int count = RequiredChunks(dataSize, chunkSize);
            if (chunks.Count != count || chunks.Any(chunk => chunk.Data.Length != chunkSize))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The chunks do not fit the data.");
            }

            ushort[] numbers = [.. chunks.Select(chunk => chunk.Number)];
            byte[][] values = [.. chunks.Select(chunk => chunk.Data)];
            byte[] data = new byte[dataSize];
            byte[] restored = new byte[chunkSize];
            for (int i = 0; i < count; i++)
            {
                int known = Array.IndexOf(numbers, (ushort)i);
                if (known < 0)
                {
                    Interpolate(numbers, values, (ushort)i, restored);
                }

                int offset = i * chunkSize;
                Array.Copy(known < 0 ? restored : values[known], 0, data, offset, Math.Min(chunkSize, dataSize - offset));
            }

            return data;
        }

        /// <summary>Evaluates the polynomials through the given chunks at another number (Lagrange interpolation).</summary>
        private static void Interpolate(ushort[] numbers, byte[][] chunks, ushort at, byte[] result)
        {
            Array.Clear(result);
            for (int i = 0; i < numbers.Length; i++)
            {
                int numerator = 1;
                int denominator = 1;
                for (int j = 0; j < numbers.Length; j++)
                {
                    if (j != i)
                    {
                        numerator = Multiply(numerator, at ^ numbers[j]);
                        denominator = Multiply(denominator, numbers[i] ^ numbers[j]);
                    }
                }

                int factor = Multiply(numerator, Invert(denominator));
                for (int k = 0; k < result.Length; k += 2)
                {
                    int product = Multiply(factor, (chunks[i][k] << 8) | chunks[i][k + 1]);
                    result[k] ^= (byte)(product >> 8);
                    result[k + 1] ^= (byte)product;
                }
            }
        }

        private static int Multiply(int a, int b)
        {
            int product = 0;
            for (; b != 0; b >>= 1)
            {
                if ((b & 1) != 0)
                {
                    product ^= a;
                }

                a <<= 1;
                if ((a & 0x10000) != 0)
                {
                    a ^= Polynomial;
                }
            }

            return product;
        }

        /// <summary>Computes a^(2^16 - 2).</summary>
        private static int Invert(int a)
        {
            if (a == 0)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "Two chunks have the same number.");
            }

            int result = 1;
            for (int i = 1; i < 16; i++)
            {
                a = Multiply(a, a);
                result = Multiply(result, a);
            }

            return result;
        }

        private static void Copy(byte[] data, int offset, byte[] chunk)
        {
            Array.Copy(data, offset, chunk, 0, Math.Min(chunk.Length, data.Length - offset));
        }
    }
}
#endif
