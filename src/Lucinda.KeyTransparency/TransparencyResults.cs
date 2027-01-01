// <copyright file="TransparencyResults.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency
{
    /// <summary>The verified value of a label.</summary>
    public sealed class TransparencySearchResult
    {
        internal TransparencySearchResult(string label, uint version, byte[] value, bool requiresMonitoring, bool requiresAudit)
        {
            Label = label;
            Version = version;
            Value = value;
            RequiresMonitoring = requiresMonitoring;
            RequiresAudit = requiresAudit;
        }

        /// <summary>Gets the label.</summary>
        public string Label { get; }

        /// <summary>Gets the version, which starts at 0 and grows with every change.</summary>
        public uint Version { get; }

        /// <summary>Gets the value.</summary>
        public byte[] Value { get; }

        /// <summary>
        /// Gets a value indicating whether the version is newer than all entries that its owner checks. The client then remembers it, and the application has to call
        /// <see cref="TransparencyClient.CreateMonitorRequest"/> regularly. <c>false</c> does not mean that the owner has looked already: this happens about once a day.
        /// </summary>
        public bool RequiresMonitoring { get; }

        /// <summary>
        /// Gets a value indicating whether the version is newer than all entries that the auditor has checked. This only happens with <see cref="TransparencyDeploymentMode.ThirdPartyAuditing"/>.
        /// A dishonest log could show such an entry to this user alone, and drop it before the auditor sees it. Search the label again after
        /// <see cref="TransparencyConfiguration.MaximumAuditorLag"/>: an error then shows that this has happened.
        /// </summary>
        public bool RequiresAudit { get; }
    }

    /// <summary>The value of a label that another user has proven with a credential.</summary>
    public sealed class TransparencyCredential
    {
        internal TransparencyCredential(string label, uint version, byte[] value, bool isConfirmed, ulong timestamp)
        {
            Label = label;
            Version = version;
            Value = value;
            IsConfirmed = isConfirmed;
            AsOf = ToTime(timestamp);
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

        /// <summary>
        /// Gets the time of the entry for which the credential shows that this was the newest version. There can be a newer one since then, for example because the key was stolen. When that
        /// matters, limit the age, and ask the sender for a new credential. As long as <see cref="IsConfirmed"/> is <c>false</c>, only the log says so. This changes when
        /// <see cref="TransparencyClient.ConfirmCredential"/> succeeds. When the credential leaves <see cref="TransparencyClient.PendingCredentials"/> without that, only the version is confirmed, and not
        /// this time.
        /// </summary>
        public DateTimeOffset AsOf { get; }

        internal static DateTimeOffset ToTime(ulong timestamp)
        {
            return DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Min(timestamp, (ulong)DateTimeOffset.MaxValue.ToUnixTimeMilliseconds()));
        }
    }

    /// <summary>A credential whose version is not yet in an entry of the log that all users know.</summary>
    public sealed class TransparencyPendingCredential
    {
        internal TransparencyPendingCredential(string label, uint version, byte[] data, ulong? confirmingPosition, bool isContradicted, ulong timestamp)
        {
            Label = label;
            Version = version;
            Data = data;
            ConfirmingPosition = confirmingPosition;
            IsContradicted = isContradicted;
            AsOf = TransparencyCredential.ToTime(timestamp);
        }

        /// <summary>Gets the label.</summary>
        public string Label { get; }

        /// <summary>Gets the version.</summary>
        public uint Version { get; }

        /// <summary>Gets the credential. If it cannot be confirmed, it is the evidence that the log is dishonest.</summary>
        public byte[] Data { get; }

        /// <summary>
        /// Gets the entry of the log that can confirm the credential, or <c>null</c> as long as there is none. Ask the sender of the credential for the result of
        /// <see cref="TransparencyLog.CreateCredentialUpdate"/> with this position, or the log in a way that does not reveal the user, and pass it to
        /// <see cref="TransparencyClient.ConfirmCredential"/>.
        /// </summary>
        public ulong? ConfirmingPosition { get; }

        /// <summary>
        /// Gets a value indicating whether the credential belongs to another history of the log than the user sees. This needs no confirmation any more: the log is dishonest, and the user must
        /// not trust the value.
        /// </summary>
        public bool IsContradicted { get; }

        /// <summary>
        /// Gets the time of the newest entry in the credential. When nobody confirms it for about a week after that, warn the user, or call
        /// <see cref="TransparencyClient.RemovePendingCredential"/> when the user does not want this contact anyway.
        /// </summary>
        public DateTimeOffset AsOf { get; }

        /// <summary>Gets a value indicating whether something has to be done now: there is a <see cref="ConfirmingPosition"/>, or the credential <see cref="IsContradicted"/>.</summary>
        public bool NeedsConfirmation => ConfirmingPosition != null || IsContradicted;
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
        /// Gets a value indicating whether the versions have the values of the request. This is also the case when an earlier answer to the same request was lost. Otherwise somebody else has
        /// created them before, and the log has ignored the request. The application must tell the user when they do not come from another device of the user.
        /// </summary>
        public bool IsOwnUpdate { get; }

        /// <summary>
        /// Gets a value indicating whether the log has proven already that it contains exactly these versions. Otherwise the next answer to
        /// <see cref="TransparencyClient.CreateOwnerMonitorRequest"/> proves it, and the application should send this request immediately. Until then nothing shows that the versions exist at all.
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
