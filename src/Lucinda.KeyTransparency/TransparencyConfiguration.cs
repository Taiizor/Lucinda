// <copyright file="TransparencyConfiguration.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// The public keys and parameters of a log, which never change. An application has to contain the configuration, or must get it in another trustworthy way: whoever can replace it
    /// can also replace the log.
    /// </summary>
    public sealed class TransparencyConfiguration
    {
        private byte[]? _encoded;

        internal TransparencyConfiguration()
        {
        }

        /// <summary>Gets the algorithms of the log.</summary>
        public TransparencyCipherSuite CipherSuite { get; internal init; }

        /// <summary>Gets how users make sure that the log is honest.</summary>
        public TransparencyDeploymentMode Mode { get; internal init; }

        /// <summary>Gets how far the newest entry of the log may be ahead of the clock of a user.</summary>
        public TimeSpan MaximumAhead { get; internal init; }

        /// <summary>Gets how old the newest entry of the log may be. The log has to add an entry more often than this, even when nothing changes.</summary>
        public TimeSpan MaximumBehind { get; internal init; }

        /// <summary>Gets how often owners are expected to monitor their labels.</summary>
        public TimeSpan ReasonableMonitoringWindow { get; internal init; }

        /// <summary>Gets the age after which the log may forget an entry, or <c>null</c> when it never does.</summary>
        public TimeSpan? MaximumLifetime { get; internal init; }

        /// <summary>Gets how far the auditor may be behind the log, for <see cref="TransparencyDeploymentMode.ThirdPartyAuditing"/>.</summary>
        public TimeSpan MaximumAuditorLag { get; internal init; }

        /// <summary>Gets the first entry that the auditor has processed, for <see cref="TransparencyDeploymentMode.ThirdPartyAuditing"/>.</summary>
        public ulong AuditorStartPosition { get; internal init; }

        /// <summary>Gets the key of the log, or of the third party that manages it.</summary>
        internal byte[] SignaturePublicKey { get; init; } = [];

        internal byte[] VrfPublicKey { get; init; } = [];

        /// <summary>Gets the key with which the service operator authorizes values, when a third party manages the log.</summary>
        internal byte[] LeafPublicKey { get; init; } = [];

        internal byte[] AuditorPublicKey { get; init; } = [];

        internal SuiteAlgorithms Algorithms { get; private set; } = null!;

        internal ulong Window => ToMilliseconds(ReasonableMonitoringWindow);

        internal ulong? Lifetime => MaximumLifetime is TimeSpan lifetime ? ToMilliseconds(lifetime) : null;

        internal byte[] Encoded => _encoded ??= Encode();

        /// <summary>Reads the configuration of a log.</summary>
        /// <param name="data">The <c>Configuration</c> structure of the draft, which <see cref="Export"/> returns.</param>
        public static CryptoResult<TransparencyConfiguration> Import(byte[] data)
        {
            return Operation.Run(() =>
            {
                WireReader reader = new(Operation.Required(data));
                TransparencyConfiguration configuration = Read(reader);
                reader.End();
                return configuration;
            });
        }

        /// <summary>Returns the configuration for applications. It is not secret.</summary>
        public byte[] Export()
        {
            return [.. Encoded];
        }

        internal static ulong ToMilliseconds(TimeSpan duration)
        {
            return (ulong)(duration.Ticks / TimeSpan.TicksPerMillisecond);
        }

        /// <summary>Checks everything that does not depend on the log.</summary>
        internal TransparencyConfiguration Validate()
        {
            Algorithms = SuiteAlgorithms.Get(CipherSuite) ?? throw TransparencyException.Malformed("The cipher suite is unknown.");
            Algorithms.Vrf.ValidatePublicKey(VrfPublicKey);
            if (!Algorithms.Signature.IsPublicKey(SignaturePublicKey) ||
                (Mode == TransparencyDeploymentMode.ThirdPartyManagement && !Algorithms.Signature.IsPublicKey(LeafPublicKey)) ||
                (Mode == TransparencyDeploymentMode.ThirdPartyAuditing && !Algorithms.Signature.IsPublicKey(AuditorPublicKey)))
            {
                throw TransparencyException.Malformed("A public key is invalid, or belongs to another cipher suite.");
            }

            return MaximumLifetime == null || (MaximumLifetime > TimeSpan.Zero && MaximumLifetime > ReasonableMonitoringWindow)
                ? this
                : throw TransparencyException.Malformed("The maximum lifetime of entries must be greater than the reasonable monitoring window.");
        }

        private static TransparencyConfiguration Read(WireReader reader)
        {
            TransparencyCipherSuite suite = (TransparencyCipherSuite)reader.UInt16();
            TransparencyDeploymentMode mode = (TransparencyDeploymentMode)reader.Byte();
            if (mode is < TransparencyDeploymentMode.ContactMonitoring or > TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                throw TransparencyException.Malformed("The deployment mode is unknown.");
            }

            bool isAudited = mode == TransparencyDeploymentMode.ThirdPartyAuditing;
            return new TransparencyConfiguration
            {
                CipherSuite = suite,
                Mode = mode,
                SignaturePublicKey = reader.Opaque(2),
                VrfPublicKey = reader.Opaque(2),
                LeafPublicKey = mode == TransparencyDeploymentMode.ThirdPartyManagement ? reader.Opaque(2) : [],
                MaximumAuditorLag = isAudited ? ReadDuration(reader) : TimeSpan.Zero,
                AuditorStartPosition = isAudited ? reader.UInt64() : 0,
                AuditorPublicKey = isAudited ? reader.Opaque(2) : [],
                MaximumAhead = ReadDuration(reader),
                MaximumBehind = ReadDuration(reader),
                ReasonableMonitoringWindow = ReadDuration(reader),
                MaximumLifetime = reader.Optional(ReadDuration),
            }.Validate();
        }

        private static TimeSpan ReadDuration(WireReader reader)
        {
            ulong milliseconds = reader.UInt64();
            return milliseconds <= (ulong)(TimeSpan.MaxValue.Ticks / TimeSpan.TicksPerMillisecond)
                ? TimeSpan.FromTicks((long)milliseconds * TimeSpan.TicksPerMillisecond)
                : throw TransparencyException.Malformed("A duration is too long.");
        }

        private byte[] Encode()
        {
            WireWriter writer = new WireWriter()
                .UInt16((ushort)CipherSuite)
                .Byte((byte)Mode)
                .Opaque(SignaturePublicKey, 2)
                .Opaque(VrfPublicKey, 2);
            if (Mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                writer.Opaque(LeafPublicKey, 2);
            }
            else if (Mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                writer.UInt64(ToMilliseconds(MaximumAuditorLag)).UInt64(AuditorStartPosition).Opaque(AuditorPublicKey, 2);
            }

            return writer
                .UInt64(ToMilliseconds(MaximumAhead))
                .UInt64(ToMilliseconds(MaximumBehind))
                .UInt64(Window)
                .Optional(Lifetime, (item, lifetime) => item.UInt64(lifetime))
                .ToArray();
        }
    }
}
