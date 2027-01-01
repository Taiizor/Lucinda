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
    /// Encrypts records before they reach an <see cref="IAsyncSessionStorage"/>. The name of a record is authenticated, so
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
        private readonly IAsyncSessionStorage _storage;
        private readonly AuthenticatedCipher _cipher;
        private readonly byte[] _key;
        private readonly byte[] _owner = Utilities.SecureRandom.GenerateBytes(16);
        private readonly SortedSet<string> _names = new(StringComparer.Ordinal);

        // Records that are not in the index any more, but could not be deleted.
        private readonly HashSet<string> _leftovers = new(StringComparer.Ordinal);

        private SealedStorage(IAsyncSessionStorage storage, AuthenticatedCipher cipher, byte[] key)
        {
            _storage = storage;
            _cipher = cipher;
            _key = key;
        }

        public static async ValueTask<SealedStorage> Open(IAsyncSessionStorage storage, AuthenticatedCipher cipher, byte[] key)
        {
            SealedStorage opened = new(storage, cipher, key);
            IReadOnlyCollection<string> names = await Access(storage.ListAsync).ConfigureAwait(false);
            string[] existing = [.. names.Where(name => name.StartsWith(Prefix, StringComparison.Ordinal))];
            if (existing.Length == 0)
            {
                await opened.WriteIndex(opened._names).ConfigureAwait(false);
            }
            else if (existing.Contains(IndexName))
            {
                await opened.ReadIndex(existing).ConfigureAwait(false);
            }
            else
            {
                throw new ProtocolException(CryptoErrorCode.StorageFailed, "The index of the storage is missing.");
            }

            await opened.Write(OwnerName, opened._owner).ConfigureAwait(false);
            return opened;
        }

        private async ValueTask ReadIndex(string[] existing)
        {
            WireReader reader = new(await Read(IndexName).ConfigureAwait(false));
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
                foreach (string name in unlisted)
                {
                    await Read(name).ConfigureAwait(false);
                }

                _names.UnionWith(unlisted);
                await WriteIndex(_names).ConfigureAwait(false);
            }
        }

        public async ValueTask Store(string kind, string id, byte[] data)
        {
            string name = NameFor(kind, id);
            await RequireOwnership().ConfigureAwait(false);
            await Write(name, data).ConfigureAwait(false);

            // Another instance may have opened the storage in the meantime. Then the caller must not use the new state.
            await RequireOwnership().ConfigureAwait(false);
            Utilities.CryptoHelpers.SecureClear(data);
            _leftovers.Remove(name);
            if (_names.Contains(name))
            {
                return;
            }

            try
            {
                await WriteIndex(_names.Append(name)).ConfigureAwait(false);
            }
            catch
            {
                try
                {
                    // The new index may have been written in spite of the error. So the old one comes first, because a record that is in the index must exist.
                    await WriteIndex(_names).ConfigureAwait(false);
                    await _storage.DeleteAsync(name).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // The first error is the one that matters.
                }

                throw;
            }

            _names.Add(name);
        }

        public async ValueTask<byte[]?> Load(string kind, string id)
        {
            string name = NameFor(kind, id);
            return _names.Contains(name) ? await Read(name).ConfigureAwait(false) : null;
        }

        public async IAsyncEnumerable<byte[]> LoadAll(string kind)
        {
            foreach (string name in _names.Where(name => name.StartsWith($"{Prefix}{kind}-", StringComparison.Ordinal)).ToArray())
            {
                yield return await Read(name).ConfigureAwait(false);
            }
        }

        public async ValueTask Delete(string kind, string id)
        {
            string name = NameFor(kind, id);
            if (_names.Contains(name))
            {
                await RequireOwnership().ConfigureAwait(false);
                await WriteIndex(_names.Where(other => other != name)).ConfigureAwait(false);
                _names.Remove(name);
                _leftovers.Add(name);
            }

            if (_leftovers.Contains(name))
            {
                await RequireOwnership().ConfigureAwait(false);
                await Access(() => _storage.DeleteAsync(name)).ConfigureAwait(false);
                _leftovers.Remove(name);
            }
        }

        private string NameFor(string kind, string id)
        {
            byte[] hash = Kdf.Hmac(_key, Encoding.UTF8.GetBytes($"{Label}/{kind}/{id}"));
            return $"{Prefix}{kind}-{Convert.ToHexString(hash, 0, 16).ToLowerInvariant()}";
        }

        private async ValueTask RequireOwnership()
        {
            byte[]? owner = await Access(() => _storage.LoadAsync(OwnerName)).ConfigureAwait(false);
            if (owner == null || !Utilities.CryptoHelpers.ConstantTimeEquals(Decrypt(OwnerName, owner), _owner))
            {
                throw new ProtocolException(CryptoErrorCode.StorageFailed, "Another instance has opened the storage.");
            }
        }

        private ValueTask WriteIndex(IEnumerable<string> names)
        {
            string[] all = [.. names];
            using WireWriter writer = new();
            writer.UInt32((uint)all.Length);
            Array.ForEach(all, name => writer.Text(name));
            return Write(IndexName, writer.ToArray());
        }

        private ValueTask Write(string name, byte[] data)
        {
            byte[] record = _cipher.Encrypt(_key, Label, data, Encoding.UTF8.GetBytes(name));
            return Access(() => _storage.StoreAsync(name, record));
        }

        private async ValueTask<byte[]> Read(string name)
        {
            byte[]? record = await Access(() => _storage.LoadAsync(name)).ConfigureAwait(false);
            return record != null
                ? Decrypt(name, record)
                : throw new ProtocolException(CryptoErrorCode.StorageFailed, "A stored record is missing.");
        }

        private byte[] Decrypt(string name, byte[] record)
        {
            return _cipher.TryDecrypt(_key, Label, record, Encoding.UTF8.GetBytes(name))
                ?? throw new ProtocolException(CryptoErrorCode.StorageFailed, "A stored record is damaged, or the storage key is wrong.");
        }

        private static async ValueTask<T> Access<T>(Func<ValueTask<T>> action)
        {
            try
            {
                return await action().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not ProtocolException)
            {
                throw new ProtocolException(CryptoErrorCode.StorageFailed, ex.Message);
            }
        }

        private static async ValueTask Access(Func<ValueTask> action)
        {
            await Access(async () =>
            {
                await action().ConfigureAwait(false);
                return true;
            }).ConfigureAwait(false);
        }
    }
}
#endif
