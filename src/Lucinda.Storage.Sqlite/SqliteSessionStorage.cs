// <copyright file="SqliteSessionStorage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Microsoft.Data.Sqlite;

namespace Lucinda.Storage.Sqlite
{
    /// <summary>
    /// Keeps records in an SQLite database. It can be the <see cref="SecureMessagingOptions.SessionStorage"/>, or the
    /// <see cref="SecureMessagingOptions.AsyncSessionStorage"/> when a slow disk must not stop a user interface.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The database belongs to one user on one device. Do not restore it from a backup: old sessions would use their keys again. Exclude the file from the
    /// automatic backups of mobile platforms.
    /// </para>
    /// <para>
    /// A change is on the disk before a method returns, and the space of a deleted or replaced record is overwritten in the database. The journal of SQLite and the
    /// disk itself may still contain old, encrypted records.
    /// </para>
    /// </remarks>
    public sealed class SqliteSessionStorage : ISessionStorage, IAsyncSessionStorage, IDisposable
    {
        private readonly object _lock = new();
        private readonly SqliteConnection _connection;
        private bool _disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="SqliteSessionStorage"/> class, and creates the database when it does not exist.
        /// </summary>
        /// <param name="path">The path of a file that only this class uses. Its directory has to exist.</param>
        /// <exception cref="ArgumentException">The path is empty.</exception>
        /// <exception cref="SqliteException">The file cannot be opened, or is not a database.</exception>
        public SqliteSessionStorage(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                throw new ArgumentException("The path is required.", nameof(path));
            }

            _connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,

                // A pooled connection would keep the file open after Dispose.
                Pooling = false,
            }.ToString());
            try
            {
                _connection.Open();

                // EXTRA also writes the directory. Otherwise a power failure could bring back the old state after a message was sent.
                Execute("PRAGMA journal_mode = DELETE");
                Execute("PRAGMA synchronous = EXTRA");
                Execute("PRAGMA secure_delete = ON");
                Execute("CREATE TABLE IF NOT EXISTS lucinda_records (name TEXT NOT NULL PRIMARY KEY, data BLOB NOT NULL) WITHOUT ROWID");
            }
            catch
            {
                _connection.Dispose();
                throw;
            }
        }

        /// <inheritdoc/>
        public string ProviderName => "SQLite";

        /// <inheritdoc/>
        public CryptoResult<bool> StoreSession(string sessionId, byte[] sessionData)
        {
            return Run("Storing the record", () =>
            {
                Store(sessionId, sessionData);
                return true;
            });
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> LoadSession(string sessionId)
        {
            return Run("Loading the record", () => Load(sessionId) ?? throw new KeyNotFoundException("There is no such record."));
        }

        /// <inheritdoc/>
        public CryptoResult<bool> DeleteSession(string sessionId)
        {
            return Run("Deleting the record", () => Delete(sessionId));
        }

        /// <inheritdoc/>
        public CryptoResult<bool> SessionExists(string sessionId)
        {
            return Run("Finding the record", () => Load(sessionId) != null);
        }

        /// <inheritdoc/>
        public CryptoResult<string[]> GetAllSessionIds()
        {
            return Run("Listing the records", List);
        }

        /// <inheritdoc/>
        public ValueTask StoreAsync(string name, byte[] data)
        {
            return new ValueTask(Task.Run(() => Store(name, data)));
        }

        /// <inheritdoc/>
        public ValueTask<byte[]?> LoadAsync(string name)
        {
            return new ValueTask<byte[]?>(Task.Run(() => Load(name)));
        }

        /// <inheritdoc/>
        public ValueTask DeleteAsync(string name)
        {
            return new ValueTask(Task.Run(() => Delete(name)));
        }

        /// <inheritdoc/>
        public ValueTask<IReadOnlyCollection<string>> ListAsync()
        {
            return new ValueTask<IReadOnlyCollection<string>>(Task.Run<IReadOnlyCollection<string>>(List));
        }

        /// <summary>Closes the database.</summary>
        public void Dispose()
        {
            lock (_lock)
            {
                _disposed = true;
                _connection.Dispose();
            }
        }

        /// <summary>Reads a setting of the connection, so that tests can check it.</summary>
        internal object? GetSetting(string name)
        {
            lock (_lock)
            {
                using SqliteCommand command = Create($"PRAGMA {name}");
                return command.ExecuteScalar();
            }
        }

        private static CryptoResult<T> Run<T>(string operation, Func<T> action)
        {
            try
            {
                return CryptoResult<T>.Success(action());
            }
            catch (Exception ex) when (ex is SqliteException or KeyNotFoundException or ArgumentException)
            {
                return CryptoResult<T>.Failure($"{operation} failed: {ex.Message}", CryptoErrorCode.StorageFailed);
            }
        }

        private void Store(string name, byte[] data)
        {
            RequireArgument(name, nameof(name));
            RequireArgument(data, nameof(data));
            Execute(
                "INSERT INTO lucinda_records (name, data) VALUES ($name, $data) ON CONFLICT (name) DO UPDATE SET data = excluded.data",
                ("$name", name),
                ("$data", data));
        }

        private byte[]? Load(string name)
        {
            RequireArgument(name, nameof(name));
            lock (_lock)
            {
                using SqliteCommand command = Create("SELECT data FROM lucinda_records WHERE name = $name", ("$name", name));
                return (byte[]?)command.ExecuteScalar();
            }
        }

        private bool Delete(string name)
        {
            RequireArgument(name, nameof(name));
            return Execute("DELETE FROM lucinda_records WHERE name = $name", ("$name", name)) > 0;
        }

        private string[] List()
        {
            lock (_lock)
            {
                using SqliteCommand command = Create("SELECT name FROM lucinda_records");
                using SqliteDataReader reader = command.ExecuteReader();
                List<string> names = [];
                while (reader.Read())
                {
                    names.Add(reader.GetString(0));
                }

                return [.. names];
            }
        }

        private int Execute(string sql, params (string Name, object Value)[] parameters)
        {
            lock (_lock)
            {
                using SqliteCommand command = Create(sql, parameters);
                return command.ExecuteNonQuery();
            }
        }

        private SqliteCommand Create(string sql, params (string Name, object Value)[] parameters)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(SqliteSessionStorage));
            }

            SqliteCommand command = _connection.CreateCommand();
            command.CommandText = sql;
            foreach ((string name, object value) in parameters)
            {
                command.Parameters.AddWithValue(name, value);
            }

            return command;
        }

        private static void RequireArgument(object? value, string name)
        {
            if (value is null or string { Length: 0 })
            {
                throw new ArgumentException($"The argument '{name}' is required.", name);
            }
        }
    }
}
