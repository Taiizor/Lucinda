// <copyright file="PortableTestRunner.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System.Diagnostics;
using System.Reflection;
using Xunit;
using Xunit.Sdk;
using Xunit.v3;

namespace Lucinda.Tests.Portable
{
    /// <summary>
    /// Runs the tests of Lucinda.Tests where the runner of xUnit does not work: on .NET 6 and 7, and in the browser, which has no threads.
    /// It supports what these tests use, which is facts and theories in classes without fixtures.
    /// </summary>
    internal static class PortableTestRunner
    {
        /// <summary>Runs all tests of this assembly.</summary>
        /// <param name="filter">
        /// A part of the names of the tests to run, or nothing for all of them. <c>2/4</c> runs the second of four parts, so that several processes can share the work.
        /// </param>
        /// <param name="log">Receives the lines of the report.</param>
        /// <returns><c>true</c> when tests ran and none failed.</returns>
        public static async Task<bool> RunAsync(string filter, Action<string> log)
        {
            int passed = 0, failed = 0, skipped = 0, index = 0;
            int[] share = [.. filter.Split('/').Select(number => int.TryParse(number, out int value) ? value : 0)];
            bool isShare = share.Length == 2 && share[0] > 0 && share[0] <= share[1];
            Stopwatch total = Stopwatch.StartNew();
            IEnumerable<MethodInfo> methods = typeof(PortableTestRunner).Assembly.GetTypes()
                .Where(type => type.IsPublic)
                .SelectMany(type => type.GetMethods())
                .Where(method => method.GetCustomAttribute<FactAttribute>() != null)
                .OrderBy(method => method.DeclaringType!.FullName, StringComparer.Ordinal);
            foreach (MethodInfo method in methods)
            {
                foreach (object?[] arguments in await GetRowsAsync(method))
                {
                    string name = $"{method.DeclaringType!.Name}.{method.Name}({string.Join(", ", arguments)})";
                    if (isShare ? index++ % share[1] != share[0] - 1 : !name.Contains(filter, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    Stopwatch watch = Stopwatch.StartNew();
                    Exception? error = await RunTestAsync(method, arguments);
                    if (error == null)
                    {
                        passed++;
                        log($"passed  {name} ({watch.ElapsedMilliseconds} ms)");
                    }
                    else if (error is SkipException)
                    {
                        skipped++;
                        log($"skipped {name}: {error.Message.Replace(DynamicSkipToken.Value, string.Empty, StringComparison.Ordinal)}");
                    }
                    else
                    {
                        failed++;
                        log($"FAILED  {name} ({watch.ElapsedMilliseconds} ms)\n{error}");
                    }

                    // Lets the browser send the output.
                    await Task.Delay(1);
                }
            }

            log($"{passed + failed + skipped} tests, {passed} passed, {failed} failed, {skipped} skipped in {total.Elapsed.TotalSeconds:F0} s");
            return failed == 0 && passed > 0;
        }

        private static async Task<IEnumerable<object?[]>> GetRowsAsync(MethodInfo method)
        {
            if (method.GetCustomAttribute<TheoryAttribute>() == null)
            {
                return [[]];
            }

            List<object?[]> rows = [];
            foreach (DataAttribute data in method.GetCustomAttributes<DataAttribute>())
            {
                if (data is MemberDataAttributeBase { MemberType: null } memberData)
                {
                    memberData.MemberType = method.DeclaringType;
                }

                rows.AddRange((await data.GetData(method, new DisposalTracker())).Select(row => row.GetData()));
            }

            return rows.Count > 0 ? rows : throw new InvalidOperationException($"The theory {method.Name} has no data.");
        }

        private static async Task<Exception?> RunTestAsync(MethodInfo method, object?[] arguments)
        {
            try
            {
                object instance = Activator.CreateInstance(method.DeclaringType!)!;
                if (method.Invoke(instance, arguments) is Task task)
                {
                    await task;
                }

                return null;
            }
            catch (TargetInvocationException ex)
            {
                return ex.InnerException;
            }
            catch (Exception ex)
            {
                return ex;
            }
        }
    }
}
