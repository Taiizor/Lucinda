// <copyright file="LogEntry.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>An entry of the log: when the prefix tree has changed, and its root since then. Section 11.8.</summary>
    internal sealed class LogEntry(ulong timestamp, byte[] prefixRoot)
    {
        public const int Size = sizeof(ulong) + SuiteAlgorithms.HashSize;

        /// <summary>Gets the time in milliseconds since 1970.</summary>
        public ulong Timestamp { get; } = timestamp;

        public byte[] PrefixRoot { get; } = prefixRoot;

        public static LogEntry Read(WireReader reader)
        {
            return new LogEntry(reader.UInt64(), reader.Raw(SuiteAlgorithms.HashSize));
        }

        public void Write(WireWriter writer)
        {
            writer.UInt64(Timestamp).Raw(PrefixRoot);
        }

        /// <summary>Returns the value of the leaf in the log tree.</summary>
        public byte[] GetValue()
        {
            return SuiteAlgorithms.Hash(new WireWriter().UInt64(Timestamp).Raw(PrefixRoot).ToArray());
        }
    }
}
