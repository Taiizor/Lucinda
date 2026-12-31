// <copyright file="RatchetLimits.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
namespace Lucinda.Protocol.Ratchet
{
    /// <summary>
    /// The limits that apply while messages are processed.
    /// </summary>
    /// <param name="MaxSkip">The number of messages that may be missing between two received messages of a chain.</param>
    /// <param name="MaxStoredKeys">The number of message keys that are kept for missing messages.</param>
    /// <param name="KeyLifetime">How long such a key is kept, in seconds.</param>
    /// <param name="PostQuantumInterval">The number of messages between two post-quantum key exchanges.</param>
    /// <param name="Now">The current Unix time in seconds.</param>
    internal sealed record RatchetLimits(int MaxSkip, int MaxStoredKeys, long KeyLifetime, int PostQuantumInterval, long Now)
    {
        /// <summary>Gets the time before which stored message keys have expired.</summary>
        public long OldestAllowed => Now - KeyLifetime;
    }
}
#endif
