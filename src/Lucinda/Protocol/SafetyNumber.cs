// <copyright file="SafetyNumber.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Internal;
using Lucinda.Utilities;
using System.Text;

namespace Lucinda.Protocol
{
    /// <summary>
    /// Computes the number that two users compare to make sure that nobody sits between them.
    /// Like the safety numbers of Signal it has 30 digits per user and is slow to compute.
    /// </summary>
    internal static class SafetyNumber
    {
        private const int Iterations = 5200;
        private const int GroupsPerIdentity = 6;

        public static string Compute(byte[] firstIdentity, byte[] secondIdentity)
        {
            string first = Digits(firstIdentity);
            string second = Digits(secondIdentity);
            return string.CompareOrdinal(first, second) <= 0 ? $"{first} {second}" : $"{second} {first}";
        }

        /// <summary>Compares two numbers and ignores how they are grouped.</summary>
        public static bool AreEqual(string first, string second)
        {
            return CryptoHelpers.ConstantTimeEquals(Normalize(first), Normalize(second));
        }

        private static byte[] Normalize(string value)
        {
            return Encoding.ASCII.GetBytes(string.Concat(value.Where(c => c is >= '0' and <= '9')));
        }

        private static string Digits(byte[] identity)
        {
            byte[] hash = Kdf.Hash(CryptoHelpers.Concatenate("Lucinda-2.0 safety number"u8.ToArray(), identity));
            for (int i = 0; i < Iterations; i++)
            {
                hash = Kdf.Hash(CryptoHelpers.Concatenate(hash, identity));
            }

            StringBuilder digits = new();
            for (int group = 0; group < GroupsPerIdentity; group++)
            {
                ulong value = 0;
                for (int i = 0; i < 5; i++)
                {
                    value = (value << 8) | hash[(group * 5) + i];
                }

                digits.Append(group == 0 ? string.Empty : " ").Append((value % 100000).ToString("D5", System.Globalization.CultureInfo.InvariantCulture));
            }

            return digits.ToString();
        }
    }
}
#endif
