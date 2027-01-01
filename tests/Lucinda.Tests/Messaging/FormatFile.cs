// <copyright file="FormatFile.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>Named values, one per line. The name of a record in a storage follows after a colon.</summary>
    internal sealed class FormatFile
    {
        public const string Version = "2.0";
        private readonly SortedDictionary<string, byte[]> _values = new(StringComparer.Ordinal);

        public byte[] this[string name] => [.. _values[name]];

        public bool Contains(string name)
        {
            return _values.ContainsKey(name);
        }

        public static FormatFile Load(CipherSuite suite)
        {
            return Load($"{Version}-{suite}");
        }

        public static FormatFile Load(string name)
        {
            using Stream stream = typeof(FormatFile).Assembly.GetManifestResourceStream($"Formats/{name}")
                ?? throw new InvalidOperationException($"There is no file with the name {name}.");
            using StreamReader reader = new(stream, Encoding.UTF8);
            return Parse(reader.ReadToEnd());
        }

        public static FormatFile Parse(string text)
        {
            FormatFile file = new();
            foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                int space = line.LastIndexOf(' ');
                file.Add(line[..space], Convert.FromBase64String(line[(space + 1)..]));
            }

            return file;
        }

        public void Add(string name, byte[] value)
        {
            _values.Add(name, [.. value]);
        }

        public void Add(string name, TestStorage storage)
        {
            foreach (KeyValuePair<string, byte[]> record in storage.Records)
            {
                Add($"{name}:{record.Key}", record.Value);
            }
        }

        public TestStorage Storage(string name)
        {
            TestStorage storage = new();
            foreach (KeyValuePair<string, byte[]> value in _values.Where(value => value.Key.StartsWith(name + ":", StringComparison.Ordinal)))
            {
                storage.Records[value.Key[(name.Length + 1)..]] = [.. value.Value];
            }

            Assert.NotEmpty(storage.Records);
            return storage;
        }

        public override string ToString()
        {
            return string.Concat(_values.Select(value => $"{value.Key} {Convert.ToBase64String(value.Value)}\n"));
        }
    }
}
