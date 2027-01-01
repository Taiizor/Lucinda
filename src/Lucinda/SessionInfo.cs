// <copyright file="SessionInfo.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Providers;

namespace Lucinda
{
    /// <summary>
    /// Describes the session that is used to send messages to a peer.
    /// </summary>
    /// <param name="Suite">The cipher suite.</param>
    /// <param name="IsAcknowledged">Whether the peer has sent a message in the session. Until then every message carries the handshake.</param>
    /// <param name="PostQuantumExchanges">The number of post-quantum key exchanges since the session was started.</param>
    /// <param name="SessionCount">The number of sessions with the peer, including earlier ones.</param>
    /// <param name="CreatedAt">The time when the session was started.</param>
    public sealed record SessionInfo(CipherSuite Suite, bool IsAcknowledged, int PostQuantumExchanges, int SessionCount, DateTimeOffset CreatedAt);
}
#endif
