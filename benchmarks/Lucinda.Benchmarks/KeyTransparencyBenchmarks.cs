// <copyright file="KeyTransparencyBenchmarks.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using BenchmarkDotNet.Attributes;
using Lucinda.KeyTransparency;
using System.Security.Cryptography;

namespace Lucinda.Benchmarks
{
    /// <summary>
    /// Benchmarks for key transparency, with a log of 5,000 users.
    /// </summary>
    [MemoryDiagnoser]
    public class KeyTransparencyBenchmarks
    {
        private const int Users = 5000;
        private DateTimeOffset _now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        private TransparencyLog _log = null!;
        private TransparencyClient _client = null!;
        private byte[] _state = null!;
        private TransparencyRequest _request = null!;
        private byte[] _answer = null!;
        private byte[] _credential = null!;

        /// <summary>Gets or sets the algorithms of the log.</summary>
        [Params(TransparencyCipherSuite.P256, TransparencyCipherSuite.Ed25519)]
        public TransparencyCipherSuite Suite { get; set; }

        /// <summary>Creates a log, and a client that has used it before.</summary>
        [GlobalSetup]
        public void CreateLog()
        {
            _log = TransparencyLog.Create(new TransparencyLogOptions { CipherSuite = Suite }, () => _now).Value;
            for (int i = 0; i < Users; i += 500)
            {
                _log.Publish(Enumerable.Range(i, 500).Select(user => new KeyValuePair<string, byte[]>($"user{user}", RandomNumberGenerator.GetBytes(65))));
                _now += TimeSpan.FromMinutes(50);
            }

            for (int i = 0; i < 40; i++)
            {
                _now += TimeSpan.FromMinutes(50);
                _log.Refresh();
            }

            _client = new TransparencyClient(_log.Configuration, () => _now);
            TransparencyRequest distinguished = _client.CreateDistinguishedRequest().Value;
            _client.ProcessDistinguishedResponse(distinguished, _log.Answer(distinguished).Value);
            _state = _client.Export();
            _request = _client.CreateSearchRequest("user7").Value;
            _answer = Answer();
            _credential = _log.CreateCredential("user8").Value;
        }

        /// <summary>The log answers a search.</summary>
        [Benchmark(Description = "Answer a search")]
        public byte[] Answer()
        {
            return _log.Answer(_request).Value;
        }

        /// <summary>The client verifies the answer. This includes reading its state.</summary>
        [Benchmark(Description = "Verify an answer")]
        public TransparencySearchResult Verify()
        {
            return TransparencyClient.Import(_log.Configuration, _state, () => _now).Value.ProcessSearchResponse(_request, _answer).Value;
        }

        /// <summary>The client verifies a credential.</summary>
        [Benchmark(Description = "Verify a credential")]
        public TransparencyCredential VerifyCredential()
        {
            return _client.VerifyCredential(_credential).Value;
        }
    }
}
