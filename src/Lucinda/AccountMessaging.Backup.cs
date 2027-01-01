// <copyright file="AccountMessaging.Backup.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.KeyDerivation;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Utilities;

namespace Lucinda
{
    /// <content>
    /// Backups of an account. They contain the key of the account and the contacts, but no sessions: after an old session is restored it would use its keys
    /// again. The restored account gets a new device instead, and new sessions.
    /// </content>
    public sealed partial class AccountMessaging
    {
        private const byte BackupType = 9;
        private const byte KeyProtected = 1;
        private const byte PasswordProtected = 2;
        private const int MaxBackupIterations = 10_000_000;

        /// <summary>
        /// Creates an encrypted backup. It contains the key of the account, the contacts with the results of comparing safety numbers, and data of the application, but
        /// no sessions and messages. Create a new one when contacts have changed.
        /// </summary>
        /// <param name="recoveryKey">The key that protects the backup.</param>
        /// <param name="applicationData">Data of the application, for example the names and members of the groups.</param>
        /// <returns>The backup, or a failure when this device does not have the key of the account. A server can store it, and learns only its size.</returns>
        public CryptoResult<byte[]> CreateBackup(RecoveryKey recoveryKey, byte[]? applicationData = null)
        {
            return Guarded.Run("Creating the backup", () =>
                SealBackup(Required(recoveryKey, nameof(recoveryKey)).ToBytes(), writer => writer.Byte(KeyProtected), applicationData));
        }

        /// <summary>
        /// Creates an encrypted backup like <see cref="CreateBackup(RecoveryKey, byte[])"/>, and protects it with a password. Whoever gets the backup can try passwords
        /// without any limit, so only a long one is safe. Prefer a <see cref="RecoveryKey"/>.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="applicationData">Data of the application, for example the names and members of the groups.</param>
        /// <returns>The backup, or a failure when this device does not have the key of the account.</returns>
        public CryptoResult<byte[]> CreateBackup(string password, byte[]? applicationData = null)
        {
            return Guarded.Run("Creating the backup", () =>
            {
                byte[] salt = SecureRandom.GenerateBytes(Pbkdf2KeyDerivation.DefaultSaltLength);
                byte[] key = DeriveBackupKey(password, salt, Pbkdf2KeyDerivation.DefaultIterations);
                return SealBackup(key, writer => writer.Byte(PasswordProtected).Vector(salt).UInt32(Pbkdf2KeyDerivation.DefaultIterations), applicationData);
            });
        }

        /// <summary>
        /// Restores the account from a backup on a new device. The device gets a number of its own. Upload <see cref="GetDeviceList"/> and new pre-keys afterwards,
        /// and start new sessions. The safety numbers stay the same.
        /// </summary>
        /// <remarks>
        /// When the lost device had the key of the account, and somebody can unlock it, that person can still take the account back. Then <see cref="CreateAccount"/> is the only safe way, and the
        /// contacts have to compare the safety number again. Contacts that the lost phone only knew from a device that is not kept are missing, see <see cref="RemoveDevice"/>. When another device has
        /// added one without knowing of the restored account, the new one needs another link. When <see cref="IsRemoved"/> becomes <c>true</c> afterwards, the account was restored before by a device
        /// whose clock was ahead. Then restore the backup again with the newest list of the server.
        /// </remarks>
        /// <param name="backup">The backup.</param>
        /// <param name="recoveryKey">The key that protects the backup.</param>
        /// <param name="latestDevices">
        /// The device list of the account from the server, or <c>null</c> when the server has none. The list in the backup may be older.
        /// </param>
        /// <param name="keptDevices">
        /// The numbers of the devices that the user still has. All others are removed, also when this is <c>null</c>. Let the user confirm each one: a server could give
        /// an old list with a device that was removed since then.
        /// </param>
        /// <returns>When the backup was created, and the data of the application.</returns>
        public CryptoResult<RestoredBackup> RestoreBackup(
            byte[] backup,
            RecoveryKey recoveryKey,
            DeviceList? latestDevices,
            IEnumerable<uint>? keptDevices = null)
        {
            return _gate.Run("Restoring the backup", () => RestoreBackupCore(backup, WithRecoveryKey(recoveryKey), latestDevices, keptDevices));
        }

        /// <summary>Restores the account from a backup that is protected with a password.</summary>
        /// <param name="backup">The backup.</param>
        /// <param name="password">The password.</param>
        /// <param name="latestDevices">The device list of the account from the server. See <see cref="RestoreBackup(byte[], RecoveryKey, DeviceList, IEnumerable{uint})"/>.</param>
        /// <param name="keptDevices">The numbers of the devices that the user still has. All others are removed.</param>
        /// <returns>When the backup was created, and the data of the application.</returns>
        public CryptoResult<RestoredBackup> RestoreBackup(
            byte[] backup,
            string password,
            DeviceList? latestDevices,
            IEnumerable<uint>? keptDevices = null)
        {
            return _gate.Run("Restoring the backup", () => RestoreBackupCore(backup, WithPassword(password), latestDevices, keptDevices));
        }

        /// <inheritdoc cref="RestoreBackup(byte[], RecoveryKey, DeviceList, IEnumerable{uint})"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<RestoredBackup>> RestoreBackupAsync(
            byte[] backup,
            RecoveryKey recoveryKey,
            DeviceList? latestDevices,
            IEnumerable<uint>? keptDevices = null,
            CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Restoring the backup", () => RestoreBackupCore(backup, WithRecoveryKey(recoveryKey), latestDevices, keptDevices), cancellationToken);
        }

        /// <inheritdoc cref="RestoreBackup(byte[], string, DeviceList, IEnumerable{uint})"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<RestoredBackup>> RestoreBackupAsync(
            byte[] backup,
            string password,
            DeviceList? latestDevices,
            IEnumerable<uint>? keptDevices = null,
            CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Restoring the backup", () => RestoreBackupCore(backup, WithPassword(password), latestDevices, keptDevices), cancellationToken);
        }

        private static byte[] DeriveBackupKey(string password, byte[] salt, int iterations)
        {
            using Pbkdf2KeyDerivation pbkdf2 = new();
            CryptoResult<byte[]> key = pbkdf2.DeriveKey(Guarded.RequireText(password, nameof(password)), salt, iterations, Kdf.KeySize);
            return key.IsSuccess ? key.Value : throw new ProtocolException(key.ErrorCode, key.Error);
        }

        /// <summary>Returns a function that reads how a backup is protected, and returns the key for it.</summary>
        private static Func<WireReader, byte[]> WithRecoveryKey(RecoveryKey recoveryKey)
        {
            return reader => reader.Byte() == KeyProtected
                ? Required(recoveryKey, nameof(recoveryKey)).ToBytes()
                : throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The backup is not protected with a recovery key.");
        }

        private static Func<WireReader, byte[]> WithPassword(string password)
        {
            return reader =>
            {
                if (reader.Byte() != PasswordProtected)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The backup is not protected with a password.");
                }

                byte[] salt = reader.Vector(256);
                uint iterations = reader.UInt32();
                return iterations is >= Pbkdf2KeyDerivation.DefaultIterations and <= MaxBackupIterations
                    ? DeriveBackupKey(password, salt, (int)iterations)
                    : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The backup has an invalid number of iterations.");
            };
        }

        private byte[] SealBackup(byte[] secret, Action<WireWriter> writeProtection, byte[]? applicationData)
        {
            byte[] payload = SerializeBackup(applicationData ?? []);
            using WireWriter header = new();
            _suite.WriteHeader(header);
            header.Byte(BackupType);
            writeProtection(header);
            byte[] key = Kdf.Hkdf(secret, null, _suite.Label("backup-key"), Kdf.KeySize);
            byte[] backup = CryptoHelpers.Concatenate(header.ToArray(), _suite.Cipher.Encrypt(key, _suite.Label("backup"), payload, header.ToArray()));
            CryptoHelpers.SecureClear(secret);
            CryptoHelpers.SecureClear(key);
            CryptoHelpers.SecureClear(payload);
            return backup;
        }

        private byte[] SerializeBackup(byte[] applicationData)
        {
            lock (_lock)
            {
                _gate.ThrowIfClosed();
                OwnAccount own = RequireManager();
                using WireWriter writer = new();
                writer.Int64(Now());
                WriteAccount(writer, own, own.PrivateKey);
                return writer.Vector(applicationData).ToArray();
            }
        }

        private async ValueTask<RestoredBackup> RestoreBackupCore(
            byte[] backup,
            Func<WireReader, byte[]> readKey,
            DeviceList? latestDevices,
            IEnumerable<uint>? keptDevices)
        {
            RequireNoAccount();
            WireReader reader = new(Required(backup, nameof(backup)));
            _suite.ReadHeader(reader);
            if (reader.Byte() != BackupType)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a backup.");
            }

            byte[] secret = readKey(reader);
            byte[] header = backup[..reader.Position];
            byte[] key = Kdf.Hkdf(secret, null, _suite.Label("backup-key"), Kdf.KeySize);
            byte[] data = _suite.Cipher.TryDecrypt(key, _suite.Label("backup"), reader.Rest(), header)
                ?? throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The recovery key or password is wrong, or the backup is damaged.");
            CryptoHelpers.SecureClear(secret);
            CryptoHelpers.SecureClear(key);

            WireReader payload = new(data);
            DateTimeOffset createdAt = DateTimeOffset.FromUnixTimeMilliseconds(payload.Int64());
            (Contact account, byte[]? privateKey, Contact[] contacts) = ReadAccount(payload);
            byte[] applicationData = payload.Vector();
            payload.End();
            CryptoHelpers.SecureClear(data);

            PublicIdentity identity = await EnsureIdentity().ConfigureAwait(false);
            if (latestDevices != null)
            {
                account = CryptoHelpers.ConstantTimeEquals(latestDevices.Verify(_suite).GetAccountDigest(_suite), account.AccountDigest)
                    ? account.WithDevices([latestDevices])
                    : throw new ProtocolException(CryptoErrorCode.IdentityChanged, "The device list belongs to another account.");
            }

            uint[] wanted = [.. keptDevices ?? []];
            DeviceEntry[] kept = [.. account.Devices.Where(entry => wanted.Contains(entry.DeviceId))];
            if (wanted.Except(kept.Select(entry => entry.DeviceId)).Any())
            {
                throw new ProtocolException(CryptoErrorCode.UnknownDevice, "A device that should be kept does not belong to the account.");
            }

            OwnAccount own = new(0, account, privateKey ?? throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The backup does not contain the key of the account."));
            if (account.Account!.WasRemoved(identity.Digest))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "This device was removed from the account before. It needs an empty storage.");
            }

            using (AsymmetricKeyPair accountKey = own.GetKeyPair())
            {
                // Devices that only the server knows do not come back either, because the account starts again with this version.
                AccountDevices devices = account.Account.Sign(_suite, accountKey, Now(), [.. kept, new DeviceEntry(identity.Digest)], startsAgain: true);
                devices.Newest.Verify(_suite);
                account = account.WithDevices(devices) with { HasNewDevices = false };
            }

            foreach (Contact contact in contacts)
            {
                await CommitContact(contact).ConfigureAwait(false);
            }

            await CommitOwn(own with { DeviceId = DeviceEntry.GetDeviceId(identity.Digest), Account = account }).ConfigureAwait(false);
            try
            {
                await Clean(account).ConfigureAwait(false);
            }
            catch (ProtocolException)
            {
                // The account is restored, and the application needs the result. What is left is done at the next start.
            }

            return new RestoredBackup(createdAt, applicationData);
        }
    }

    /// <summary>What a restored backup contained besides the account.</summary>
    /// <param name="CreatedAt">When the backup was created.</param>
    /// <param name="ApplicationData">The data of the application.</param>
    public sealed record RestoredBackup(DateTimeOffset CreatedAt, byte[] ApplicationData);
}
#endif
