// <copyright file="ParserTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System.Reflection;
using Xunit;

namespace Lucinda.Tests.Fuzzing
{
    /// <summary>
    /// Input from strangers must lead to an error: never to an exception, and never to a large allocation because of a wrong length. The project Lucinda.Tests.Fuzz
    /// searches for such inputs much longer. What it finds goes into the directory Regressions.
    /// </summary>
    public class ParserTests
    {
        private const int Rounds = 40;

        [Fact]
        public void DamagedInput_NeverThrowsOrAllocatesMuch()
        {
            Random random = new(1);
            foreach (FuzzTarget target in FuzzTargets.Create())
            {
                foreach (byte[] seed in target.Seeds)
                {
                    Run(target, seed);
                    for (int round = 0; round < Rounds; round++)
                    {
                        Run(target, Damage(seed, round, random));
                    }
                }
            }
        }

        [Fact]
        public void EarlierFindings_StayFixed()
        {
            const string Prefix = "Regressions/";
            Dictionary<string, FuzzTarget> targets = FuzzTargets.Create().ToDictionary(target => target.Name);
            Assembly assembly = typeof(ParserTests).Assembly;
            foreach (string name in assembly.GetManifestResourceNames().Where(name => name.StartsWith(Prefix, StringComparison.Ordinal)))
            {
                // For example Regressions/device-list/repeated-device, or with the separators of Windows.
                string targetName = name[Prefix.Length..].Split('/', '\\')[0];
                using Stream stream = assembly.GetManifestResourceStream(name)!;
                using MemoryStream data = new();
                stream.CopyTo(data);
                if (targets.TryGetValue(targetName, out FuzzTarget? target))
                {
                    Run(target, data.ToArray());
                }
                else
                {
                    Assert.Contains(targetName, new[] { "kem-ciphertext", "kem-key", "p384-point", "p384-signature", "rsa-key" });
                }
            }
        }

        private static void Run(FuzzTarget target, byte[] data)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            try
            {
                target.Run(data);
            }
            catch (Exception ex)
            {
                Assert.Fail($"{target.Name} with {Convert.ToHexString(data)}: {ex}");
            }

            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.True(allocated < 50_000_000, $"{target.Name} allocated {allocated} bytes for {data.Length} bytes of input.");
        }

        private static byte[] Damage(byte[] seed, int round, Random random)
        {
            byte[] data = [.. seed];
            switch (round % 5)
            {
                case 0:
                    return data[..random.Next(data.Length)];
                case 1:
                    // Large numbers at places where lengths and counts are.
                    int start = random.Next(Math.Min(data.Length, 200));
                    data.AsSpan(start, Math.Min(4, data.Length - start)).Fill((byte)(random.Next(2) == 0 ? 0xFF : 0x7F));
                    return data;
                case 2:
                    random.NextBytes(data.AsSpan(random.Next(data.Length)));
                    return data;
                case 3:
                    data[random.Next(data.Length)] ^= (byte)(1 << random.Next(8));
                    return data;
                default:
                    data = new byte[random.Next(300)];
                    random.NextBytes(data);
                    return data;
            }
        }
    }
}
