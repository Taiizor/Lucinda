// <copyright file="BrowserStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Runtime.InteropServices.JavaScript;

namespace Lucinda.Samples.Browser
{
    /// <summary>
    /// Keeps the records of <see cref="SecureMessaging"/> in the localStorage of the browser. They are already encrypted when they arrive here.
    /// </summary>
    internal sealed partial class BrowserStorage(string prefix) : ISessionStorage
    {
        public string ProviderName => "localStorage";

        public CryptoResult<bool> StoreSession(string sessionId, byte[] sessionData)
        {
            try
            {
                SetItem(prefix + sessionId, Convert.ToBase64String(sessionData));
                return CryptoResult<bool>.Success(true);
            }
            catch (JSException ex)
            {
                // The browser limits the size, usually to 5 MB.
                return CryptoResult<bool>.Failure(ex.Message, CryptoErrorCode.StorageFailed);
            }
        }

        public CryptoResult<byte[]> LoadSession(string sessionId)
        {
            string? value = GetItem(prefix + sessionId);
            return value != null
                ? CryptoResult<byte[]>.Success(Convert.FromBase64String(value))
                : CryptoResult<byte[]>.Failure("The record does not exist.", CryptoErrorCode.StorageFailed);
        }

        public CryptoResult<bool> DeleteSession(string sessionId)
        {
            RemoveItem(prefix + sessionId);
            return CryptoResult<bool>.Success(true);
        }

        public CryptoResult<bool> SessionExists(string sessionId)
        {
            return CryptoResult<bool>.Success(GetItem(prefix + sessionId) != null);
        }

        public CryptoResult<string[]> GetAllSessionIds()
        {
            using JSObject storage = JSHost.GlobalThis.GetPropertyAsJSObject("localStorage")!;
            return CryptoResult<string[]>.Success(
                [.. GetKeys(storage).Where(key => key.StartsWith(prefix, StringComparison.Ordinal)).Select(key => key[prefix.Length..])]);
        }

        [JSImport("globalThis.localStorage.setItem")]
        private static partial void SetItem(string key, string value);

        [JSImport("globalThis.localStorage.getItem")]
        private static partial string? GetItem(string key);

        [JSImport("globalThis.localStorage.removeItem")]
        private static partial void RemoveItem(string key);

        [JSImport("globalThis.Object.keys")]
        private static partial string[] GetKeys(JSObject storage);
    }
}
