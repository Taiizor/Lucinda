// <copyright file="SynchronousStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;

namespace Lucinda.Internal
{
    /// <summary>
    /// Uses an <see cref="ISessionStorage"/> as an <see cref="IAsyncSessionStorage"/>. All tasks are complete when they are returned.
    /// </summary>
    internal sealed class SynchronousStorage(ISessionStorage storage) : IAsyncSessionStorage
    {
        public ValueTask StoreAsync(string name, byte[] data)
        {
            Check(storage.StoreSession(name, data));
            return default;
        }

        public ValueTask<byte[]?> LoadAsync(string name)
        {
            return new ValueTask<byte[]?>(Check(storage.SessionExists(name)) ? Check(storage.LoadSession(name)) : null);
        }

        public ValueTask DeleteAsync(string name)
        {
            Check(storage.DeleteSession(name));
            return default;
        }

        public ValueTask<IReadOnlyCollection<string>> ListAsync()
        {
            return new ValueTask<IReadOnlyCollection<string>>(Check(storage.GetAllSessionIds()));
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
