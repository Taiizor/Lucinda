// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Tests.Fuzzing;
using SharpFuzz;
using SharpFuzz.Common;
using System.Runtime.InteropServices;

// seeds <directory>          writes the seeds of every target into a directory of its own
// fuzz <target>              processes inputs of AFL++
// replay <target> <files>    processes files without AFL++, to look at a finding
unsafe
{
    // The instrumented code counts its branches here until AFL++ supplies the memory.
    Trace.SharedMem = (byte*)NativeMemory.AllocZeroed(1 << 16);
}

string command = args.ElementAtOrDefault(0) ?? string.Empty;
IReadOnlyList<FuzzTarget> targets = FuzzTargets.Create();
switch (command)
{
    case "seeds":
        foreach (FuzzTarget target in targets)
        {
            string directory = Directory.CreateDirectory(Path.Combine(args[1], target.Name)).FullName;
            for (int i = 0; i < target.Seeds.Length; i++)
            {
                await File.WriteAllBytesAsync(Path.Combine(directory, $"seed-{i}"), target.Seeds[i]);
            }

            Console.WriteLine(target.Name);
        }

        return 0;

    case "fuzz":
        Action<byte[]> run = targets.Single(target => target.Name == args[1]).Run;
        Fuzzer.Run(stream =>
        {
            using MemoryStream data = new();
            stream.CopyTo(data);
            run(data.ToArray());
        });
        return 0;

    case "replay":
        FuzzTarget replayed = targets.Single(target => target.Name == args[1]);
        int findings = 0;
        foreach (string file in args.Skip(2))
        {
            try
            {
                replayed.Run(await File.ReadAllBytesAsync(file));
                Console.WriteLine($"{file}: no finding");
            }
            catch (Exception ex)
            {
                findings++;
                Console.WriteLine($"{file}: {ex}");
            }
        }

        return findings == 0 ? 0 : 1;

    default:
        Console.WriteLine("Use run.sh.");
        return 2;
}
