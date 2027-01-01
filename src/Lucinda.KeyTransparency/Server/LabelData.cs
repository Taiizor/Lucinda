// <copyright file="LabelData.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;

namespace Lucinda.KeyTransparency.Server
{
    /// <summary>A version of a label on the server.</summary>
    /// <param name="Position">The entry that has added the version.</param>
    /// <param name="Proof">The proof of the verifiable random function.</param>
    /// <param name="Key">The key in the prefix tree.</param>
    /// <param name="Commitment">The commitment to the value.</param>
    /// <param name="Opening">The opening of the commitment.</param>
    /// <param name="Value">The value, or <c>null</c> for a version that was skipped.</param>
    internal sealed record StoredVersion(ulong Position, byte[] Proof, byte[] Key, byte[] Commitment, byte[] Opening, LabelValue? Value);

    /// <summary>A label on the server.</summary>
    internal sealed class LabelData(TransparencyConfiguration configuration, byte[] vrfPrivateKey, string label)
    {
        // Lookups also need the keys of versions that do not exist. Their number is small, because it grows with the logarithm of the version.
        private readonly Dictionary<uint, (byte[] Proof, byte[] Key)> _missing = [];

        /// <summary>Gets all versions.</summary>
        public List<StoredVersion> Versions { get; } = [];

        public uint? GreatestVersion => Versions.Count == 0 ? null : (uint)Versions.Count - 1;

        public (byte[] Proof, byte[] Key) Evaluate(uint version)
        {
            if (version < Versions.Count)
            {
                return (Versions[(int)version].Proof, Versions[(int)version].Key);
            }

            if (!_missing.TryGetValue(version, out (byte[] Proof, byte[] Key) result))
            {
                result = configuration.Algorithms.Evaluate(vrfPrivateKey, LabelValue.GetVrfInput(label, version));
                _missing.Add(version, result);
            }

            return result;
        }

        public void Add(StoredVersion version)
        {
            _missing.Remove((uint)Versions.Count);
            Versions.Add(version);
        }

        public byte[] GetKey(uint version)
        {
            return Evaluate(version).Key;
        }

        /// <summary>Returns the greatest version in an entry of the log.</summary>
        public uint? GetGreatestVersion(ulong position)
        {
            int index = Versions.FindLastIndex(version => version.Position <= position);
            return index < 0 ? null : (uint)index;
        }

        /// <summary>Returns what the log tells about versions.</summary>
        /// <param name="versions">The versions.</param>
        /// <param name="hasCommitment">Returns whether the user needs the commitment to an existing version.</param>
        public BinaryLadderStep[] GetSteps(IEnumerable<uint> versions, Func<uint, bool> hasCommitment)
        {
            return [.. versions.Select(version => new BinaryLadderStep(
                Evaluate(version).Proof, version < Versions.Count && hasCommitment(version) ? Versions[(int)version].Commitment : null))];
        }
    }
}
