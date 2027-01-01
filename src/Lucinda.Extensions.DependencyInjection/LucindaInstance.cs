// <copyright file="LucindaInstance.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda;
using Lucinda.Abstractions;

namespace Microsoft.Extensions.DependencyInjection
{
    /// <summary>
    /// Gives access to the <see cref="SecureMessaging"/> or <see cref="AccountMessaging"/> of the application. The instance is created, and its storage is
    /// opened, when it is needed for the first time. It lives as long as the service provider.
    /// </summary>
    /// <typeparam name="T">The class.</typeparam>
    public sealed class LucindaInstance<T> : IDisposable, IAsyncDisposable
        where T : class, IDisposable, IAsyncDisposable
    {
        private readonly object _lock = new();
        private readonly Func<Task<T>> _open;
        private Task<T>? _instance;
        private bool _disposed;

        internal LucindaInstance(Func<Task<T>> open)
        {
            _open = open;
        }

        /// <summary>Gets the instance. All callers get the same one.</summary>
        /// <returns>The instance. After a failure the next call tries again.</returns>
        public Task<T> GetAsync()
        {
            lock (_lock)
            {
                if (_disposed)
                {
                    throw new ObjectDisposedException(nameof(LucindaInstance<T>));
                }

                if (_instance == null || _instance.IsFaulted || _instance.IsCanceled)
                {
                    _instance = _open();
                }

                return _instance;
            }
        }

        /// <summary>Wipes the keys of the instance from memory.</summary>
        public void Dispose()
        {
            // An instance that is still being opened is disposed as soon as it is there.
            Close()?.ContinueWith(
                static instance => instance.Result.Dispose(),
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnRanToCompletion | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        /// <summary>Wipes the keys of the instance from memory.</summary>
        /// <returns>A task that ends when the keys are wiped.</returns>
        public async ValueTask DisposeAsync()
        {
            Task<T>? instance = Close();
            if (instance == null)
            {
                return;
            }

            try
            {
                await (await instance.ConfigureAwait(false)).DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception) when (!instance.IsCompletedSuccessfully)
            {
                // The instance was never created, and whoever asked for it has got the error.
            }
        }

        private Task<T>? Close()
        {
            lock (_lock)
            {
                Task<T>? instance = _disposed ? null : _instance;
                _disposed = true;
                return instance;
            }
        }
    }
}
