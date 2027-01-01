// <copyright file="Session.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Internal;
using Lucinda.Protocol.Ratchet;

namespace Lucinda.Protocol
{
    /// <summary>
    /// How a session was started. This never changes.
    /// </summary>
    /// <param name="HandshakeId">The hash of the handshake header.</param>
    /// <param name="SignedPreKeyId">The own signed pre-key that was used, or zero when the local user started the session.</param>
    /// <param name="OneTimePreKeyId">The own one-time pre-key that was used, or zero.</param>
    internal sealed record SessionOrigin(byte[] HandshakeId, long SignedPreKeyId, long OneTimePreKeyId);

    /// <summary>One session with a peer. Immutable except for the ratchet, which callers only change on a clone.</summary>
    /// <param name="Origin">How the session was started.</param>
    /// <param name="Ratchet">The state of the ratchet.</param>
    /// <param name="PendingHandshake">
    /// The handshake header that goes in front of every message until the peer answers, or <c>null</c> when the peer has answered or
    /// started the session.
    /// </param>
    /// <param name="CreatedAt">The time in seconds when the local user created the session.</param>
    /// <param name="LastUsedAt">The time in seconds of the last message.</param>
    internal sealed record Session(SessionOrigin Origin, TripleRatchet Ratchet, byte[]? PendingHandshake, long CreatedAt, long LastUsedAt)
    {
        public void Write(WireWriter writer)
        {
            writer
                .Vector(Origin.HandshakeId)
                .Int64(Origin.SignedPreKeyId)
                .Int64(Origin.OneTimePreKeyId)
                .Optional(PendingHandshake)
                .Int64(CreatedAt)
                .Int64(LastUsedAt);
            Ratchet.Write(writer);
        }

        public static Session Read(SuiteContext suite, WireReader reader)
        {
            SessionOrigin origin = new(reader.Vector(), reader.Int64(), reader.Int64());
            byte[]? pendingHandshake = reader.Optional();
            long createdAt = reader.Int64();
            long lastUsedAt = reader.Int64();
            return new Session(origin, TripleRatchet.Read(suite, reader), pendingHandshake, createdAt, lastUsedAt);
        }
    }

    /// <summary>
    /// Everything that is known about a peer. Immutable: changes create a new record, which replaces the old one after
    /// it was stored.
    /// </summary>
    /// <param name="PeerId">The name that the application uses for the peer.</param>
    /// <param name="Identity">The digest of the identity of the peer.</param>
    /// <param name="IsVerified">Whether the user compared the safety number.</param>
    /// <param name="PendingIdentity">The digest of a different identity that the peer presented, if any.</param>
    /// <param name="LastSentAt">The time in milliseconds of the last message to the peer. It never decreases.</param>
    /// <param name="PeerSentAt">
    /// The time in milliseconds at which the peer sent its latest message, according to its own clock. An earlier message is a late one,
    /// and has no influence on the choice of the session.
    /// </param>
    /// <param name="Sessions">The sessions. The first one is used for sending.</param>
    internal sealed record PeerRecord(
        string PeerId,
        byte[] Identity,
        bool IsVerified,
        byte[]? PendingIdentity,
        long LastSentAt,
        long PeerSentAt,
        IReadOnlyList<Session> Sessions)
    {
        public byte[] Serialize(SuiteContext suite)
        {
            using WireWriter writer = new();
            suite.WriteHeader(writer);
            writer.Text(PeerId).Vector(Identity).Bool(IsVerified).Optional(PendingIdentity).Int64(LastSentAt).Int64(PeerSentAt).UInt32((uint)Sessions.Count);
            foreach (Session session in Sessions)
            {
                session.Write(writer);
            }

            return writer.ToArray();
        }

        public static PeerRecord Deserialize(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            suite.ReadHeader(reader);
            string peerId = reader.Text(int.MaxValue);
            byte[] identity = reader.Vector();
            bool isVerified = reader.Bool();
            byte[]? pendingIdentity = reader.Optional();
            long lastSentAt = reader.Int64();
            long peerSentAt = reader.Int64();
            Session[] sessions = new Session[reader.Count(16)];
            for (int i = 0; i < sessions.Length; i++)
            {
                sessions[i] = Session.Read(suite, reader);
            }

            reader.End();
            return new PeerRecord(peerId, identity, isVerified, pendingIdentity, lastSentAt, peerSentAt, sessions);
        }
    }
}
#endif
