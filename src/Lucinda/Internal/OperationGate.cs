// <copyright file="OperationGate.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;

namespace Lucinda.Internal
{
    /// <summary>
    /// Runs the operations that change the state of an instance one after the other, whether the caller waits for them or not.
    /// </summary>
    /// <param name="owner">The name of the class, for exceptions.</param>
    /// <param name="isAsync">Whether the storage is an <see cref="IAsyncSessionStorage"/>, so that no operation may block the thread.</param>
    internal sealed class OperationGate(string owner, bool isAsync)
    {
        private readonly SemaphoreSlim _semaphore = new(1, 1);

        // The operation that called the current code, also across threads.
        private readonly AsyncLocal<object?> _caller = new();
        private volatile object? _current;
        private volatile bool _closed;

        /// <summary>Runs an operation and waits for its end.</summary>
        public CryptoResult<T> Run<T>(string operation, Func<ValueTask<T>> action)
        {
            ThrowIfClosed();
            if (isAsync)
            {
                return CryptoResult<T>.Failure(
                    $"{operation} failed: The storage is asynchronous. Use the method whose name ends with Async.",
                    CryptoErrorCode.InvalidArgument);
            }

            if (IsReentrant())
            {
                return Reentrant<T>(operation);
            }

            Enter();
            object? caller = _caller.Value;
            try
            {
                ThrowIfClosed();
                _caller.Value = _current = new object();

                // Without an asynchronous storage the task is complete already.
                ValueTask<CryptoResult<T>> task = Guarded.RunAsync(operation, action);
                return task.IsCompleted ? task.Result : task.AsTask().GetAwaiter().GetResult();
            }
            finally
            {
                _caller.Value = caller;
                Leave();
            }
        }

        /// <summary>Runs an operation. It can be cancelled as long as it waits for others, but not when it has started.</summary>
        public async Task<CryptoResult<T>> RunAsync<T>(string operation, Func<ValueTask<T>> action, CancellationToken cancellationToken)
        {
            ThrowIfClosed();
            if (IsReentrant())
            {
                return Reentrant<T>(operation);
            }

            await _semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ThrowIfClosed();
                _caller.Value = _current = new object();
                return await Guarded.RunAsync(operation, action).ConfigureAwait(false);
            }
            finally
            {
                Leave();
            }
        }

        /// <summary>Waits for the running operation, and lets no other one start.</summary>
        /// <returns><c>true</c> for the first call.</returns>
        public bool Close()
        {
            ThrowIfReentrant();
            Enter();
            return EndClosing();
        }

        /// <summary>Waits for the running operation, and lets no other one start.</summary>
        /// <returns><c>true</c> for the first call.</returns>
        public async ValueTask<bool> CloseAsync()
        {
            ThrowIfReentrant();
            await _semaphore.WaitAsync().ConfigureAwait(false);
            return EndClosing();
        }

        public void ThrowIfClosed()
        {
            if (_closed)
            {
                throw new ObjectDisposedException(owner);
            }
        }

        private static CryptoResult<T> Reentrant<T>(string operation)
        {
            return CryptoResult<T>.Failure(
                $"{operation} failed: The instance is in use by the function that called this one.",
                CryptoErrorCode.InvalidArgument);
        }

        /// <summary>
        /// Tells whether the running operation has called this code, for example from a storage or a callback. Waiting for its end would take forever.
        /// </summary>
        private bool IsReentrant()
        {
            object? caller = _caller.Value;
            return caller != null && ReferenceEquals(caller, _current);
        }

        private void ThrowIfReentrant()
        {
            if (IsReentrant())
            {
                throw new InvalidOperationException("The instance cannot be disposed by a function that it has called.");
            }
        }

        private void Enter()
        {
            // A browser has only one thread, which cannot wait. With a synchronous storage there is never a reason to.
            if (!_semaphore.Wait(0))
            {
                _semaphore.Wait();
            }
        }

        private void Leave()
        {
            _current = null;
            _semaphore.Release();
        }

        private bool EndClosing()
        {
            bool isFirst = !_closed;
            _closed = true;
            _semaphore.Release();
            return isFirst;
        }
    }
}
#endif
