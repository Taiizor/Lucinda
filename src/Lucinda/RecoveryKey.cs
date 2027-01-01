// <copyright file="RecoveryKey.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;
using System.Text;

namespace Lucinda
{
    /// <summary>
    /// A random key that protects a backup of <see cref="AccountMessaging"/>. The user writes it down, or keeps it in a password manager. Whoever has it and the
    /// backup can take over the account.
    /// </summary>
    public sealed class RecoveryKey : IDisposable
    {
        /// <summary>The size of the key in bytes.</summary>
        public const int Size = Kdf.KeySize;

        // The alphabet of Crockford's Base32 has no letters that look like a digit.
        private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        private const int ChecksumSize = 3;
        private const int TextLength = (Size + ChecksumSize) * 8 / 5;
        private const int GroupLength = 4;
        private readonly byte[] _key;
        private bool _disposed;

        private RecoveryKey(byte[] key)
        {
            _key = key;
        }

        /// <summary>Generates a key.</summary>
        /// <returns>The key.</returns>
        public static RecoveryKey Generate()
        {
            return new RecoveryKey(SecureRandom.GenerateBytes(Size));
        }

        /// <summary>Uses a key from elsewhere, for example from the key store of the operating system.</summary>
        /// <param name="key">The key, which has to be random or come from a slow password hash.</param>
        /// <returns>The key.</returns>
        /// <exception cref="ArgumentException">The key does not have <see cref="Size"/> bytes, or consists of zeros, like one that was wiped.</exception>
        public static RecoveryKey FromBytes(byte[] key)
        {
            return Guarded.IsKey(key, Size)
                ? new RecoveryKey([.. key])
                : throw new ArgumentException($"The key needs {Size} bytes, which cannot all be zero.", nameof(key));
        }

        /// <summary>Reads what <see cref="ToText"/> has returned. Case, spaces and hyphens do not matter, and O and I count as 0 and 1.</summary>
        /// <param name="text">The text that the user has typed.</param>
        /// <returns>The key, or a failure. A typing error is noticed, except for one in 16 million cases.</returns>
        public static CryptoResult<RecoveryKey> Parse(string text)
        {
            return Guarded.Run("Reading the recovery key", () =>
            {
                byte[] data = new byte[Size + ChecksumSize];
                int count = 0;
                foreach (char c in text ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The text is required."))
                {
                    if (c == '-' || char.IsWhiteSpace(c))
                    {
                        continue;
                    }

                    int value = Alphabet.IndexOf(char.ToUpperInvariant(c) switch
                    {
                        'O' => '0',
                        'I' or 'L' => '1',
                        char other => other,
                    });
                    if (value < 0 || count == TextLength)
                    {
                        throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The text is not a recovery key.");
                    }

                    for (int bit = 4; bit >= 0; bit--)
                    {
                        int position = (count * 5) + 4 - bit;
                        data[position / 8] |= (byte)(((value >> bit) & 1) << (7 - (position % 8)));
                    }

                    count++;
                }

                byte[] key = data[..Size];
                bool isValid = count == TextLength && data.AsSpan(Size).SequenceEqual(GetChecksum(key));
                CryptoHelpers.SecureClear(data);
                return isValid
                    ? new RecoveryKey(key)
                    : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The recovery key is incomplete or contains a typing error.");
            });
        }

        /// <summary>Gets the key as a text that the user can write down.</summary>
        /// <returns>14 groups of four characters with a checksum.</returns>
        /// <exception cref="ObjectDisposedException">The key was wiped.</exception>
        public string ToText()
        {
            byte[] data = [.. RequireKey(), .. GetChecksum(_key)];
            StringBuilder text = new(TextLength + (TextLength / GroupLength));
            for (int i = 0; i < TextLength; i++)
            {
                int value = 0;
                for (int position = i * 5; position < (i + 1) * 5; position++)
                {
                    value = (value << 1) | ((data[position / 8] >> (7 - (position % 8))) & 1);
                }

                text.Append(i > 0 && i % GroupLength == 0 ? "-" : string.Empty).Append(Alphabet[value]);
            }

            CryptoHelpers.SecureClear(data);
            return text.ToString();
        }

        /// <summary>Gets a copy of the key.</summary>
        /// <returns>The key.</returns>
        /// <exception cref="ObjectDisposedException">The key was wiped.</exception>
        public byte[] ToBytes()
        {
            return [.. RequireKey()];
        }

        /// <summary>Wipes the key from memory.</summary>
        public void Dispose()
        {
            _disposed = true;
            CryptoHelpers.SecureClear(_key);
        }

        /// <summary>A wiped key consists of zeros. Everybody could open a backup that is protected with it.</summary>
        private byte[] RequireKey()
        {
            return _disposed ? throw new ObjectDisposedException(nameof(RecoveryKey)) : _key;
        }

        private static byte[] GetChecksum(byte[] key)
        {
            using WireWriter writer = new();
            return Kdf.Hash(writer.Text("Lucinda-2.0/recovery-key").Raw(key).ToArray())[..ChecksumSize];
        }
    }
}
#endif
