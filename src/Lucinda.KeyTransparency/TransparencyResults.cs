// <copyright file="TransparencyResults.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency
{
    /// <summary>The verified value of a label.</summary>
    public sealed class TransparencySearchResult
    {
        internal TransparencySearchResult(string label, uint version, byte[] value, bool requiresMonitoring)
        {
            Label = label;
            Version = version;
            Value = value;
            RequiresMonitoring = requiresMonitoring;
        }

        /// <summary>Gets the label.</summary>
        public string Label { get; }

        /// <summary>Gets the version, which starts at 0 and grows with every change.</summary>
        public uint Version { get; }

        /// <summary>Gets the value.</summary>
        public byte[] Value { get; }

        /// <summary>
        /// Gets a value indicating whether the version is so new that its owner may not have checked it. The client then remembers it, and the application has to call
        /// <see cref="TransparencyClient.CreateMonitorRequest"/> regularly.
        /// </summary>
        public bool RequiresMonitoring { get; }
    }

    /// <summary>The value of a label that another user has proven with a credential.</summary>
    public sealed class TransparencyCredential
    {
        internal TransparencyCredential(string label, uint version, byte[] value, bool isConfirmed)
        {
            Label = label;
            Version = version;
            Value = value;
            IsConfirmed = isConfirmed;
        }

        /// <summary>Gets the label.</summary>
        public string Label { get; }

        /// <summary>Gets the version, which was the newest one when the credential was created.</summary>
        public uint Version { get; }

        /// <summary>Gets the value.</summary>
        public byte[] Value { get; }

        /// <summary>
        /// Gets a value indicating whether the version is in an entry of the log that all users know. Otherwise the client remembers the credential in
        /// <see cref="TransparencyClient.PendingCredentials"/> until this is the case.
        /// </summary>
        public bool IsConfirmed { get; }
    }

    /// <summary>A credential whose version is not yet in an entry of the log that all users know.</summary>
    public sealed class TransparencyPendingCredential
    {
        internal TransparencyPendingCredential(string label, uint version, byte[] data, bool needsConfirmation)
        {
            Label = label;
            Version = version;
            Data = data;
            NeedsConfirmation = needsConfirmation;
        }

        /// <summary>Gets the label.</summary>
        public string Label { get; }

        /// <summary>Gets the version.</summary>
        public uint Version { get; }

        /// <summary>Gets the credential. If it cannot be confirmed, it is the evidence that the log is dishonest.</summary>
        public byte[] Data { get; }

        /// <summary>
        /// Gets a value indicating whether there is an entry that can confirm the credential. Ask its sender for the result of <see cref="TransparencyLog.CreateCredentialUpdate"/>, or the log
        /// in a way that does not reveal the user, and pass it to <see cref="TransparencyClient.ConfirmCredential"/>.
        /// </summary>
        public bool NeedsConfirmation { get; }
    }

    /// <summary>New versions of a label, for its owner.</summary>
    public sealed class TransparencyUpdateResult
    {
        internal TransparencyUpdateResult(bool isOwnUpdate, bool isProven, IReadOnlyList<TransparencyVersion> versions)
        {
            IsOwnUpdate = isOwnUpdate;
            IsProven = isProven;
            Versions = versions;
        }

        /// <summary>
        /// Gets a value indicating whether the versions are those of the request. Otherwise somebody else has created them before, and the log has ignored the request. The application
        /// must tell the user when they do not come from another device of the user.
        /// </summary>
        public bool IsOwnUpdate { get; }

        /// <summary>
        /// Gets a value indicating whether the log has proven already that it contains exactly these versions. Otherwise the next answer to
        /// <see cref="TransparencyClient.CreateOwnerMonitorRequest"/> proves it, and the application should send this request immediately.
        /// </summary>
        public bool IsProven { get; }

        /// <summary>Gets the new versions.</summary>
        public IReadOnlyList<TransparencyVersion> Versions { get; }
    }

    /// <summary>A version of a label.</summary>
    public sealed class TransparencyVersion
    {
        internal TransparencyVersion(uint version, byte[] value)
        {
            Version = version;
            Value = value;
        }

        /// <summary>Gets the version.</summary>
        public uint Version { get; }

        /// <summary>Gets the value.</summary>
        public byte[] Value { get; }
    }
}
