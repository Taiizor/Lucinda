// <copyright file="TransparencyLogOptions.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency
{
    /// <summary>The parameters of a new log. They cannot change later.</summary>
    public sealed class TransparencyLogOptions
    {
        /// <summary>Gets or sets the algorithms. The default is <see cref="TransparencyCipherSuite.P256"/>.</summary>
        public TransparencyCipherSuite CipherSuite { get; set; } = TransparencyCipherSuite.P256;

        /// <summary>Gets or sets how far the newest entry may be ahead of the clock of a user. The default is 5 minutes.</summary>
        public TimeSpan MaximumAhead { get; set; } = TimeSpan.FromMinutes(5);

        /// <summary>
        /// Gets or sets how old the newest entry may be. The default is one hour. A server has to call <see cref="TransparencyLog.Refresh"/> more often than this, and users notice when it
        /// hides changes for longer.
        /// </summary>
        public TimeSpan MaximumBehind { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// Gets or sets how often owners are expected to monitor their labels. The default is one day. Everybody who searches a label has to monitor it for about this time.
        /// </summary>
        public TimeSpan ReasonableMonitoringWindow { get; set; } = TimeSpan.FromDays(1);

        /// <summary>Gets or sets the age after which users do not rely on an entry anymore. The default is <c>null</c>: entries are valid forever.</summary>
        public TimeSpan? MaximumLifetime { get; set; }

        /// <summary>
        /// Gets or sets the public key of a <see cref="TransparencyAuditor"/>. The log then works in the mode <see cref="TransparencyDeploymentMode.ThirdPartyAuditing"/>.
        /// </summary>
        public byte[]? AuditorPublicKey { get; set; }

        /// <summary>Gets or sets how far the auditor may be behind the log. The default is one hour.</summary>
        public TimeSpan MaximumAuditorLag { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// Gets or sets the public key of a <see cref="TransparencyServiceOperator"/>. The log then works in the mode <see cref="TransparencyDeploymentMode.ThirdPartyManagement"/>.
        /// </summary>
        public byte[]? ServiceOperatorPublicKey { get; set; }
    }
}
