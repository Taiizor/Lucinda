// <copyright file="FileSessionStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.KeyManagement
{
    /// <summary>
    /// Stores sessions as files in a directory. Files are replaced atomically, so a crash leaves either the old or the
    /// new content.
    /// </summary>
    /// <remarks>
    /// The class does not encrypt. <see cref="SecureMessaging"/> encrypts its records before it stores them; other callers have to do the
    /// same. A change is on the disk when the method returns, as far as the operating system and the file system keep that promise.
    /// </remarks>
    public sealed class FileSessionStorage : ISessionStorage
    {
        private const string Extension = ".session";
        private readonly object _lock = new();
        private readonly string _directory;

        /// <summary>
        /// Initializes a new instance of the <see cref="FileSessionStorage"/> class.
        /// </summary>
        /// <param name="directory">The directory. It is created when it does not exist.</param>
        public FileSessionStorage(string directory)
        {
            if (string.IsNullOrEmpty(directory))
            {
                throw new ArgumentException("A directory is required.", nameof(directory));
            }

            _directory = Path.GetFullPath(directory);
            Directory.CreateDirectory(_directory);
        }

        /// <inheritdoc/>
        public string ProviderName => "File";

        /// <inheritdoc/>
        public CryptoResult<bool> StoreSession(string sessionId, byte[] sessionData)
        {
            return Run("Storing the session", () =>
            {
                ArgumentNullException.ThrowIfNull(sessionData);
                string path = GetPath(sessionId);
                string temporary = path + ".tmp";
                using (FileStream stream = new(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    stream.Write(sessionData);
                    stream.Flush(flushToDisk: true);
                }

                DurableFile.Replace(temporary, path);
                return true;
            });
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> LoadSession(string sessionId)
        {
            return Run("Loading the session", () => File.ReadAllBytes(GetPath(sessionId)));
        }

        /// <inheritdoc/>
        public CryptoResult<bool> DeleteSession(string sessionId)
        {
            return Run("Deleting the session", () =>
            {
                string path = GetPath(sessionId);
                bool exists = File.Exists(path);
                DurableFile.Delete(path);
                return exists;
            });
        }

        /// <inheritdoc/>
        public CryptoResult<bool> SessionExists(string sessionId)
        {
            return Run("Looking for the session", () => File.Exists(GetPath(sessionId)));
        }

        /// <inheritdoc/>
        public CryptoResult<string[]> GetAllSessionIds()
        {
            return Run("Listing the sessions", () => Directory
                .EnumerateFiles(_directory, "*" + Extension)
                .Select(path => Path.GetFileNameWithoutExtension(path)!)
                .ToArray());
        }

        private CryptoResult<T> Run<T>(string operation, Func<T> action)
        {
            lock (_lock)
            {
                return Guarded.Run(operation, action);
            }
        }

        private string GetPath(string sessionId)
        {
            // Only names that are safe on every file system, which also keeps paths inside the directory.
            if (string.IsNullOrEmpty(sessionId)
                || sessionId.Length > 200
                || !sessionId.All(c => c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_'))
            {
                throw new ArgumentException("A session ID may only contain letters, digits, '-' and '_'.", nameof(sessionId));
            }

            return Path.Combine(_directory, sessionId + Extension);
        }
    }
}
#endif
