// <copyright file="TestInstrumentation.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Android.App;
using Android.OS;
using Android.Runtime;
using Lucinda.Tests.Portable;
using System.Runtime.InteropServices;

namespace Lucinda.Tests.Mobile
{
    /// <summary>Runs the tests when it is started with "am instrument". The output goes to the log with the tag Lucinda.</summary>
    [Instrumentation(Name = "io.github.taiizor.lucinda.TestInstrumentation")]
    public sealed class TestInstrumentation : Instrumentation
    {
        private const string Tag = "Lucinda";

        public TestInstrumentation(IntPtr handle, JniHandleOwnership ownership)
            : base(handle, ownership)
        {
        }

        public override void OnCreate(Bundle? arguments)
        {
            base.OnCreate(arguments);
            Start();
        }

        public override void OnStart()
        {
            base.OnStart();
            bool succeeded = false;
            try
            {
                Log($"{RuntimeInformation.FrameworkDescription} on {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture}");

                // This thread belongs to the instrumentation and may wait.
                succeeded = PortableTestRunner.RunAsync(string.Empty, Log).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                Log(ex.ToString());
            }

            Log($"Exit code: {(succeeded ? 0 : 1)}");
            Finish(succeeded ? Result.Ok : Result.Canceled, new Bundle());
        }

        private static void Log(string message)
        {
            foreach (string line in message.Split('\n'))
            {
                Android.Util.Log.Info(Tag, line);
            }
        }
    }
}
