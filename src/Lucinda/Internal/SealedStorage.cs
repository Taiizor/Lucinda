// <copyright file="SealedStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using System.Text;

namespace Lucinda.Internal
{
    /// <summary>
    /// Encrypts records before they reach an <see cref="ISessionStorage"/>. The name of a record is authenticated, so
    /// records cannot be exchanged, and it does not reveal the name of the peer.
    /// </summary>
    /// <remarks>
    /// An encrypted index lists the names of all records. It shows when the storage key is wrong, and when somebody deleted a
    /// record. It cannot show that the index or the whole storage was replaced by an older copy. Another record names the instance that
    /// opened the storage last. Only this one may write, because two instances would use the same keys.
    /// </remarks>
    internal sealed class SealedStorage
    {
        private const string Label = "Lucinda-2.0/storage";
        private const string Prefix = "lucinda2-";
        private const string IndexName = Prefix + "index";
        private const string OwnerName = Prefix + "owner";
        private readonly ISessionStorage _storage;
        private readonly AuthenticatedCipher _cipher;
        private readonly byte[] _key;
        private readonly byte[] _owner = Utilities.SecureRandom.GenerateBytes(16);
        private readonly SortedSet<string> _names = new(StringComparer.Ordinal);

        public SealedStorage(ISessionStorage storage, AuthenticatedCipher cipher, byte[] key)
        {
            _storage = storage;
            _cipher = cipher;
            _key = key;
            string[] existing = [.. Check(storage.GetAllSessionIds()).Where(name => name.StartsWith(Prefix, StringComparison.Ordinal))];
            if (existing.Length == 0)
            {
                Seal(IndexName, SerializeIndex(_names));
                Seal(OwnerName, _owner);
                return;
            }

            if (!existing.Contains(IndexName))
            {
                throw new ProtocolException(CryptoErrorCode.StorageFailed, "The index of the storage is missing.");
            }

            ReadIndex(existing);
            Seal(OwnerName, _owner);
        }

        private void ReadIndex(string[] existing)
        {
            WireReader reader = new(Open(IndexName));
            int count = reader.Count(4);
            for (int i = 0; i < count; i++)
            {
                _names.Add(reader.Text());
            }

            reader.End();
            if (_names.Except(existing).Any())
            {
                throw new ProtocolException(CryptoErrorCode.StorageFailed, "A stored record is missing.");
            }

            // A new record is written before the index. After a crash in between the index is one record behind.
            string[] unlisted = [.. existing.Where(name => name != IndexName && name != OwnerName && !_names.Contains(name))];
            if (unlisted.Length > 0)
            {
                Array.ForEach(unlisted, name => Open(name));
                _names.UnionWith(unlisted);
                Seal(IndexName, SerializeIndex(_names));
            }
        }

        public void Store(string kind, string id, byte[] data)
        {
            string name = NameFor(kind, id);
            RequireOwnership();
            Seal(name, data);

            // Another instance may have opened the storage in the meantime. Then the caller must not use the new state.
            RequireOwnership();
            Utilities.CryptoHelpers.SecureClear(data);
            if (_names.Contains(name))
            {
                return;
            }

            try
            {
                Seal(IndexName, SerializeIndex(_names.Append(name)));
            }
            catch
            {
                _storage.DeleteSession(name);
                throw;
            }

            _names.Add(name);
        }

        public byte[]? Load(string kind, string id)
        {
            string name = NameFor(kind, id);
            return _names.Contains(name) ? Open(name) : null;
        }

        public IEnumerable<byte[]> LoadAll(string kind)
        {
            return _names.Where(name => name.StartsWith($"{Prefix}{kind}-", StringComparison.Ordinal)).Select(Open);
        }

        public void Delete(string kind, string id)
        {
            string name = NameFor(kind, id);
            if (_names.Contains(name))
            {
                RequireOwnership();
                Seal(IndexName, SerializeIndex(_names.Where(other => other != name)));
                _names.Remove(name);
                Check(_storage.DeleteSession(name));
            }
        }

        private string NameFor(string kind, string id)
        {
            byte[] hash = Kdf.Hmac(_key, Encoding.UTF8.GetBytes($"{Label}/{kind}/{id}"));
            return $"{Prefix}{kind}-{Convert.ToHexString(hash, 0, 16).ToLowerInvariant()}";
        }

        private void RequireOwnership()
        {
            if (!Check(_storage.SessionExists(OwnerName)) || !Utilities.CryptoHelpers.ConstantTimeEquals(Open(OwnerName), _owner))
            {
                throw new ProtocolException(CryptoErrorCode.StorageFailed, "Another instance has opened the storage.");
            }
        }

        private static byte[] SerializeIndex(IEnumerable<string> names)
        {
            string[] all = [.. names];
            using WireWriter writer = new();
            writer.UInt32((uint)all.Length);
            Array.ForEach(all, name => writer.Text(name));
            return writer.ToArray();
        }

        private void Seal(string name, byte[] data)
        {
            Check(_storage.StoreSession(name, _cipher.Encrypt(_key, Label, data, Encoding.UTF8.GetBytes(name))));
        }

        private byte[] Open(string name)
        {
            return _cipher.TryDecrypt(_key, Label, Check(_storage.LoadSession(name)), Encoding.UTF8.GetBytes(name))
                ?? throw new ProtocolException(CryptoErrorCode.StorageFailed, "A stored record is damaged, or the storage key is wrong.");
        }

        private static T Check<T>(CryptoResult<T> result)
        {
            return result.IsSuccess
                ? result.Value
                : throw new ProtocolException(CryptoErrorCode.StorageFailed, result.Error);
        }
    }
}
#endif
