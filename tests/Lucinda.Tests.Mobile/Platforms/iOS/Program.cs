// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Foundation;
using Lucinda.Tests.Portable;
using System.Runtime.InteropServices;
using UIKit;

namespace Lucinda.Tests.Mobile
{
    /// <summary>Runs the tests when the application starts, writes the output to the console, and ends.</summary>
    internal static class Program
    {
        private static void Main(string[] args)
        {
            UIApplication.Main(args, null, typeof(TestApplication));
        }
    }

    /// <summary>The application. It has no user interface.</summary>
    [Register("TestApplication")]
    public sealed class TestApplication : UIApplicationDelegate
    {
        public override bool FinishedLaunching(UIApplication application, NSDictionary? launchOptions)
        {
            _ = Task.Run(RunAsync);
            return true;
        }

        private static async Task RunAsync()
        {
            bool succeeded = false;
            try
            {
                Console.WriteLine($"{RuntimeInformation.FrameworkDescription} on {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture}");
                succeeded = await PortableTestRunner.RunAsync(string.Empty, Console.WriteLine);
            }
            catch (Exception ex)
            {
                Console.WriteLine(ex);
            }

            Console.WriteLine($"Exit code: {(succeeded ? 0 : 1)}");
            Environment.Exit(succeeded ? 0 : 1);
        }
    }
}
