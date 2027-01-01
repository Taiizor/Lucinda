// <copyright file="IndexedDbSessionStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Runtime.InteropServices.JavaScript;
using System.Runtime.Versioning;

namespace Lucinda.Storage.Browser
{
    /// <summary>
    /// Keeps records in the IndexedDB of the browser. Use it as <see cref="SecureMessagingOptions.AsyncSessionStorage"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A browser may delete the data of a site when space runs out, and some delete it when the site was not visited for some days. Call
    /// <see cref="RequestPersistenceAsync"/> to ask for an exception. When the data is gone, the user is a new device for everybody.
    /// </para>
    /// <para>
    /// When the user opens the application in a second tab, the first one can no longer change anything, and its methods fail with
    /// <see cref="CryptoErrorCode.StorageFailed"/>. Scripts of the same site can read the records, which are encrypted, and everything that the application itself
    /// can read.
    /// </para>
    /// </remarks>
    [SupportedOSPlatform("browser")]
    public sealed partial class IndexedDbSessionStorage : IAsyncSessionStorage, IDisposable
    {
        private const string Module = "Lucinda.Storage.Browser";
        private readonly JSObject _database;

        private IndexedDbSessionStorage(JSObject database)
        {
            _database = database;
        }

        /// <summary>Opens a database, and creates it when it does not exist.</summary>
        /// <param name="databaseName">The name of a database that only this class uses.</param>
        /// <param name="moduleUrl">
        /// The address of the script of this package, relative to the directory <c>_framework</c> of the application. Set it when the application serves
        /// the file somewhere else.
        /// </param>
        /// <returns>The storage.</returns>
        /// <exception cref="JSException">The browser does not allow the access to the database, for example in some private windows.</exception>
        public static async Task<IndexedDbSessionStorage> OpenAsync(
            string databaseName,
            string moduleUrl = "../_content/Lucinda.Storage.Browser/indexeddb.js")
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(databaseName);
            await JSHost.ImportAsync(Module, moduleUrl).ConfigureAwait(false);
            return new IndexedDbSessionStorage(await Open(databaseName).ConfigureAwait(false));
        }

        /// <summary>Asks the browser not to delete the data by itself. Some browsers ask the user.</summary>
        /// <returns><c>true</c> when the browser agrees.</returns>
        public Task<bool> RequestPersistenceAsync()
        {
            return Persist();
        }

        /// <inheritdoc/>
        public ValueTask StoreAsync(string name, byte[] data)
        {
            return new ValueTask(Store(_database, name, data));
        }

        /// <inheritdoc/>
        public async ValueTask<byte[]?> LoadAsync(string name)
        {
            using JSObject? record = await Load(_database, name).ConfigureAwait(false);
            return record?.GetPropertyAsByteArray("data");
        }

        /// <inheritdoc/>
        public ValueTask DeleteAsync(string name)
        {
            return new ValueTask(Delete(_database, name));
        }

        /// <inheritdoc/>
        public async ValueTask<IReadOnlyCollection<string>> ListAsync()
        {
            string names = await List(_database).ConfigureAwait(false);
            return names.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        }

        /// <summary>Closes the database.</summary>
        public void Dispose()
        {
            if (!_database.IsDisposed)
            {
                Close(_database);
                _database.Dispose();
            }
        }

        [JSImport("open", Module)]
        private static partial Task<JSObject> Open(string name);

        [JSImport("persist", Module)]
        private static partial Task<bool> Persist();

        [JSImport("store", Module)]
        private static partial Task Store(JSObject database, string name, byte[] data);

        [JSImport("load", Module)]
        private static partial Task<JSObject?> Load(JSObject database, string name);

        [JSImport("remove", Module)]
        private static partial Task Delete(JSObject database, string name);

        [JSImport("list", Module)]
        private static partial Task<string> List(JSObject database);

        [JSImport("close", Module)]
        private static partial void Close(JSObject database);
    }
}
