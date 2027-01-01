// <copyright file="FuzzTarget.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.Tests.Fuzzing
{
    /// <summary>Code that gets data from strangers.</summary>
    /// <param name="Name">The name, which is also the name of the directory with earlier findings.</param>
    /// <param name="Seeds">Valid inputs, from which the fuzzer starts.</param>
    /// <param name="Run">Processes an input. It only throws when the code has a bug.</param>
    internal sealed record FuzzTarget(string Name, byte[][] Seeds, Action<byte[]> Run);

    /// <summary>The code accepted something that it should not have accepted, or two implementations disagree.</summary>
    internal sealed class FuzzFindingException(string message) : Exception(message);
}
