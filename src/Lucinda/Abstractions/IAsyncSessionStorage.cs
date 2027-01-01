// <copyright file="IAsyncSessionStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
namespace Lucinda.Abstractions
{
    /// <summary>
    /// A storage for sessions whose operations take a while, such as a database, or IndexedDB in a browser. Lucinda encrypts the records
    /// before it stores them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// When a method returns, its change has to be permanent. Otherwise a crash could bring back an old state, and keys would be used again. For the
    /// same reason the methods cannot be cancelled.
    /// </para>
    /// <para>Every exception counts as a failure of the storage. The operation that needed it then fails without changing anything.</para>
    /// <para>An instance of <see cref="SecureMessaging"/> or <see cref="AccountMessaging"/> never calls two methods at the same time.</para>
    /// </remarks>
    public interface IAsyncSessionStorage
    {
        /// <summary>Stores a record, and replaces an earlier one with the same name.</summary>
        /// <param name="name">The name of the record. It has less than 100 characters: letters, digits and hyphens.</param>
        /// <param name="data">The encrypted record.</param>
        /// <returns>A task that ends when the record is stored permanently.</returns>
        ValueTask StoreAsync(string name, byte[] data);

        /// <summary>Loads a record.</summary>
        /// <param name="name">The name of the record.</param>
        /// <returns>The record, or <c>null</c> when there is none with this name.</returns>
        ValueTask<byte[]?> LoadAsync(string name);

        /// <summary>Deletes a record. Nothing happens when there is none with this name.</summary>
        /// <param name="name">The name of the record.</param>
        /// <returns>A task that ends when the record is deleted.</returns>
        ValueTask DeleteAsync(string name);

        /// <summary>Lists the names of all records.</summary>
        /// <returns>The names. Those that do not come from Lucinda are ignored.</returns>
        ValueTask<IReadOnlyCollection<string>> ListAsync();
    }
}
#endif
