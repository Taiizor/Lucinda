// <copyright file="BrowserTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Asymmetric;
using Lucinda.KeyExchange;
using Lucinda.Signatures;
using Lucinda.Symmetric;
using Xunit;

namespace Lucinda.Tests.Browser
{
    /// <summary>
    /// The browser lacks some algorithms. This has to be reported, and nothing may be replaced by something weaker.
    /// </summary>
    public class BrowserTests
    {
        [Fact]
        public void TestsRunInTheBrowser()
        {
            Assert.True(OperatingSystem.IsBrowser());
        }

        [Fact]
        public void WithoutTheProviderPackage_MessagingReportsWhatIsMissing()
        {
            string message = Assert.Throws<PlatformNotSupportedException>(() => new SecureMessaging()).Message;
            Assert.Contains("Lucinda.BouncyCastle", message);
            Assert.Throws<PlatformNotSupportedException>(() => new EndToEndEncryption());
        }

        [Fact]
        public void ClassesThatNeedTheOperatingSystem_ReportIt()
        {
            Assert.Throws<PlatformNotSupportedException>(() => new RsaEncryption());
            Assert.Throws<PlatformNotSupportedException>(() => new RsaSignature());
            Assert.Throws<PlatformNotSupportedException>(() => new EcdhKeyExchange());
            Assert.Throws<PlatformNotSupportedException>(() => new EcdsaSignature());
            using AesGcmEncryption gcm = new();
            gcm.Encrypt([1]).Fails(CryptoErrorCode.AlgorithmUnavailable);
            gcm.Decrypt(new byte[40]).Fails(CryptoErrorCode.AlgorithmUnavailable);
            using RsaAesHybridEncryption hybrid = new();
            hybrid.GenerateKeyPair().Fails(CryptoErrorCode.AlgorithmUnavailable);
        }
    }
}
