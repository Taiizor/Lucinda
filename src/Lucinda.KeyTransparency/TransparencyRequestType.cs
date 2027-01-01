// <copyright file="TransparencyRequestType.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency
{
    /// <summary>The operations of section 13 of the draft.</summary>
    public enum TransparencyRequestType
    {
        /// <summary>Somebody searches the value of a label.</summary>
        Search = 1,

        /// <summary>Somebody who has searched a label monitors it.</summary>
        Monitor = 2,

        /// <summary>The owner of a label begins to monitor it.</summary>
        OwnerInit = 3,

        /// <summary>The owner of a label monitors it.</summary>
        OwnerMonitor = 4,

        /// <summary>The owner of a label changes its value, or wants to know about changes.</summary>
        Update = 5,

        /// <summary>Somebody asks for the entries of the log that all users know.</summary>
        Distinguished = 6,
    }
}
