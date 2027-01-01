// <copyright file="TransparencyDeploymentMode.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency
{
    /// <summary>How the users of a log make sure that it is honest.</summary>
    public enum TransparencyDeploymentMode
    {
        /// <summary>Nobody but the users checks the log. After a search they have to monitor the label for a while.</summary>
        ContactMonitoring = 1,

        /// <summary>A third party runs the log, and the service operator authorizes every change. Users trust that the two do not collude.</summary>
        ThirdPartyManagement = 2,

        /// <summary>The service operator runs the log, and a third party audits every change. Users trust that the two do not collude.</summary>
        ThirdPartyAuditing = 3,
    }
}
