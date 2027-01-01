// <copyright file="SampleTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System.Diagnostics;
using System.Reflection;
using System.Text;
using Xunit;

namespace Lucinda.Samples.Tests
{
    public class SampleTests
    {
        public static readonly string SamplesDirectory = Path.GetFullPath(Metadata("SamplesDirectory").Replace('\\', '/'));

        /// <summary>The lines that each sample has to print in this order. A line that ends with an asterisk is the start of one.</summary>
        private static readonly Dictionary<string, string[]> Expected = new()
        {
            ["Lucinda.Samples"] =
            [
                "=== Encryption for a recipient (ECDH P-384 + ML-KEM-1024) ===",
                "Decrypted:  Hello, Bob!",
                "=== Encryption with proof of the sender (ECDSA P-384 + ML-DSA-87) ===",
                "From Alice:   From Alice",
                "From Mallory: Decrypting failed: The message was not signed by the expected sender.",
                "Decrypted: Sensitive data",
                "Decrypted: Diary",
                "ECDSA-P384-SHA384: True",
                "Same key on both sides: True",
                "The data was changed.",
            ],
            ["Lucinda.Samples.SecureMessaging"] =
            [
                "Uploaded 71 KB with 10 one-time pre-keys",
                "Alice: I have news.",
                "Alice: Hi Bob, are you there?",
                "Alice, once more: DuplicateMessage",
                "Bob:   Answer 1",
                "Alice: Question 1",
                "Bob:   Answer 4",
                "Alice: Question 4",
                "P384MLKem1024, *",
                "Same number on both sides: True",
            ],
            ["Lucinda.Samples.FilesAndBackup"] =
            [
                "The server stores 5004964 bytes for 5000000",
                "Bob has the same video: True",
                "Error: Decrypting failed: The data was changed or is incomplete.",
                "Bob's copy is untouched: True",
                "Alice writes down 14 groups of 4 characters",
                "Typing error: Reading the recovery key failed: The recovery key is incomplete or contains a typing error.",
                "Groups: book club: bob",
                "Bob is still verified: True",
                "Bob reads: This is my new phone",
                "Bob sees the same safety number: True",
                "Bob rejects the old phone: True",
            ],
            ["Lucinda.Samples.KeyTransparency"] =
            [
                "The log contains version 0 of her key: True",
                "Bob accepts the account of Alice: True",
                "Bob accepts the account of a stranger: False",
                "Her key is new, so Bob keeps an eye on it: True",
                "Bob has to continue: False",
                "Alice finds only her own key: True",
                "The proof for the key of alice is valid: True, *",
                "Alice finds only her own key: False",
                "Somebody else has published version 1: True",
            ],
            ["Lucinda.Samples.MultiDevice"] =
            [
                "The code has 149 bytes",
                "The laptop is device 2 of the account",
                "Bob: Hi Bob (from alice)",
                "Laptop: Hi Bob (copy for bob)",
                "Phone: Hi Alice (from bob)",
                "Laptop: Hi Alice (from bob)",
                "One safety number for all devices: True",
                "Bob: My laptop is gone (from alice)",
                "Bob rejects the thief: True",
                "Bob sends to devices: 1",
            ],
            ["Lucinda.Samples.SealedSender"] =
            [
                "The server accepts the message: True",
                "The server accepts spam: False",
                "The message contains the name of Alice: False",
                "alice: Hello Bob, this is Alice",
                "bob: Hi Alice",
                "472 bytes, as every short message",
            ],
            ["Lucinda.Samples.SignalProtocol"] =
            [
                "Before the restart",
                "After the restart",
                "6 encrypted files",
                "IdentityChanged: *",
                "This is my new phone",
                "P384MLKem1024 *",
                "X25519MLKem768 *",
                "ClassicalP384 *",
            ],
            ["Lucinda.Samples.GroupMessaging.Hybrid"] = ["File: 5000028 bytes, *", "bob: True", "carol: True", "dave: True"],
            ["Lucinda.Samples.GroupMessaging.PerRecipient"] =
            [
                "bob: The meeting starts at nine.",
                "carol: The meeting starts at nine.",
                "dave: The meeting starts at nine.",
                "carol with the copy for bob: AuthenticationFailed",
            ],
            ["Lucinda.Samples.GroupMessaging.SenderKeys"] =
            [
                "bob reads from alice: Hello group!",
                "carol reads from alice: Hello group!",
                "alice reads from bob: Hi Alice",
                "alice has to replace the key: True",
                "bob has to replace the key: True",
                "bob reads from alice: Only for Bob",
                "carol: Decrypting the group message failed: *",
            ],
        };

        public static TheoryData<string> Samples()
        {
            return [.. Expected.Keys];
        }

        [Fact]
        public void EverySample_IsTested()
        {
            IEnumerable<string> samples = Directory.GetFiles(SamplesDirectory, "*.csproj", SearchOption.AllDirectories)
                .Select(path => Path.GetFileNameWithoutExtension(path))
                .Where(name => name != "Lucinda.Samples.Browser")
                .Order(StringComparer.Ordinal);
            Assert.Equal(samples, Expected.Keys.Order(StringComparer.Ordinal));
        }

        [Theory]
        [MemberData(nameof(Samples))]
        public async Task Sample_PrintsWhatItShould(string name)
        {
            CancellationToken cancellation = TestContext.Current.CancellationToken;
            string assembly = Path.Combine(SamplesDirectory, name, Metadata("SampleOutput"), name + ".dll");
            using Process process = Process.Start(new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet", [assembly])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
            })!;
            Task<string> output = process.StandardOutput.ReadToEndAsync(cancellation);
            Task<string> errors = process.StandardError.ReadToEndAsync(cancellation);
            await process.WaitForExitAsync(cancellation).WaitAsync(TimeSpan.FromMinutes(2), cancellation);

            string text = await output;
            Assert.Equal(string.Empty, await errors);
            Assert.True(process.ExitCode == 0, $"Exit code {process.ExitCode}:\n{text}");
            using IEnumerator<string> lines = text.Split('\n', StringSplitOptions.TrimEntries).AsEnumerable().GetEnumerator();
            foreach (string expected in Expected[name])
            {
                bool found = false;
                while (!found && lines.MoveNext())
                {
                    found = expected.EndsWith('*')
                        ? lines.Current.StartsWith(expected[..^1], StringComparison.Ordinal)
                        : lines.Current == expected;
                }

                Assert.True(found, $"The line \"{expected}\" is missing or in the wrong place:\n{text}");
            }
        }

        private static string Metadata(string key)
        {
            return typeof(SampleTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(attribute => attribute.Key == key).Value!;
        }
    }
}
