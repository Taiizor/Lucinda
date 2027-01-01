// <copyright file="ChangedAnswerTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using System.Security.Cryptography;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    public class ChangedAnswerTests
    {
        [Theory]
        [InlineData(TransparencyRequestType.Search)]
        [InlineData(TransparencyRequestType.Monitor)]
        [InlineData(TransparencyRequestType.OwnerInit)]
        [InlineData(TransparencyRequestType.OwnerMonitor)]
        [InlineData(TransparencyRequestType.Update)]
        [InlineData(TransparencyRequestType.Distinguished)]
        public void Answer_WithAnyChangedByte_IsRejected(TransparencyRequestType type)
        {
            TransparencyNetwork network = new();
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            Wait(3);
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key");
            network.Update(alice, "alice", "key 2", "key 3", "key 4");

            // Otherwise the client goes back to the time before these versions after an error.
            network.MonitorOwned(alice, "alice");
            network.Search(bob, "alice");
            network.UpdateDistinguished(bob);
            Wait(3);
            Value(network.Log.Publish([new("bob", Bytes("key of Bob"))]));
            Wait(28);

            (TransparencyClient client, CryptoResult<TransparencyRequest> created) = type switch
            {
                TransparencyRequestType.Search => (bob, bob.CreateSearchRequest("alice", 2)),
                TransparencyRequestType.Monitor => (bob, bob.CreateMonitorRequest("alice")),
                TransparencyRequestType.OwnerInit => (bob, bob.CreateOwnerInitRequest("bob", bob.DistinguishedPositions[^1])),
                TransparencyRequestType.OwnerMonitor => (alice, alice.CreateOwnerMonitorRequest("alice")),
                TransparencyRequestType.Update => (alice, alice.CreateUpdateRequest("alice", Bytes("key 5"), Bytes("key 6"))),
                _ => (bob, bob.CreateDistinguishedRequest()),
            };
            TransparencyRequest request = Value(created);
            byte[] answer = network.Send(request);
            byte[] state = client.Export();

            // Browsers and emulators are much slower.
            int step = OperatingSystem.IsBrowser() || OperatingSystem.IsAndroid() || OperatingSystem.IsIOS() ? 9 : 1;
            for (int i = RandomNumberGenerator.GetInt32(step); i < answer.Length; i += step)
            {
                byte[] changed = [.. answer];
                changed[i] ^= (byte)(1 << RandomNumberGenerator.GetInt32(8));
                Assert.False(Process(changed), $"Byte {i} of {answer.Length}");
            }

            Assert.False(Process(answer[..^1]));
            Assert.False(Process([.. answer, 0]));
            Assert.Equal(state, client.Export());
            Assert.True(Process(answer));
            Assert.NotEqual(state, client.Export());

            void Wait(int hours)
            {
                for (; hours > 0; hours--)
                {
                    network.Now += TimeSpan.FromHours(1);
                    Value(network.Log.Refresh());
                }
            }

            bool Process(byte[] data)
            {
                return type switch
                {
                    TransparencyRequestType.Search => client.ProcessSearchResponse(request, data).IsSuccess,
                    TransparencyRequestType.Monitor => client.ProcessMonitorResponse(request, data).IsSuccess,
                    TransparencyRequestType.OwnerInit => client.ProcessOwnerInitResponse(request, data).IsSuccess,
                    TransparencyRequestType.OwnerMonitor => client.ProcessOwnerMonitorResponse(request, data).IsSuccess,
                    TransparencyRequestType.Update => client.ProcessUpdateResponse(request, data).IsSuccess,
                    _ => client.ProcessDistinguishedResponse(request, data).IsSuccess,
                };
            }
        }
    }
}
