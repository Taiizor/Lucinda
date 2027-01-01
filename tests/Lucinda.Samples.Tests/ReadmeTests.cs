// <copyright file="ReadmeTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.BouncyCastle;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using System.Text.RegularExpressions;
using Xunit;

namespace Lucinda.Samples.Tests
{
    /// <summary>
    /// Compiles every C# example of the documentation, each one on its own as a reader would copy it.
    /// </summary>
    public partial class ReadmeTests
    {
        private const string ImplicitUsings =
            "global using System; global using System.Collections.Generic; global using System.IO; global using System.Linq; global using System.Threading; global using System.Threading.Tasks;";

        private static readonly string Repository = Path.GetFullPath(Path.Combine(SampleTests.SamplesDirectory, ".."));

        public static TheoryData<string, int> Examples()
        {
            TheoryData<string, int> data = [];
            foreach (string file in new[] { "README.md", "src/Lucinda/README.MD" }
                .Concat(Directory.GetFiles(Path.Combine(Repository, "src"), "README.md", SearchOption.AllDirectories).Select(path => Path.GetRelativePath(Repository, path)))
                .Concat(Directory.GetFiles(Path.Combine(Repository, "docs"), "*.md").Select(path => Path.GetRelativePath(Repository, path)))
                .Select(path => path.Replace('\\', '/'))
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                for (int i = 0; i < ReadExamples(file).Length; i++)
                {
                    data.Add(file, i);
                }
            }

            return data;
        }

        [Theory]
        [MemberData(nameof(Examples))]
        public void Example_Compiles(string file, int number)
        {
            CancellationToken cancellation = TestContext.Current.CancellationToken;
            string code = ReadExamples(file)[number];
            CSharpParseOptions options = new(LanguageVersion.Preview);
            IEnumerable<string> assemblies = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator);
            CSharpCompilation compilation = CSharpCompilation.Create(
                "Example",
                [CSharpSyntaxTree.ParseText(ImplicitUsings, options, cancellationToken: cancellation), CSharpSyntaxTree.ParseText(code, options, cancellationToken: cancellation)],
                assemblies.Distinct().Select(path => MetadataReference.CreateFromFile(path)),
                new CSharpCompilationOptions(OutputKind.ConsoleApplication, nullableContextOptions: NullableContextOptions.Enable));
            Diagnostic[] problems = [.. compilation.GetDiagnostics(cancellation).Where(diagnostic =>
                diagnostic.Severity == DiagnosticSeverity.Error || (diagnostic.Severity == DiagnosticSeverity.Warning && diagnostic.Id is not "CS8321"))];
            Assert.True(problems.Length == 0, $"{string.Join('\n', problems.Select(problem => problem.ToString()))}\n\n{code}");
        }

        [Fact]
        public void BothReadmes_HaveTheSameExamples()
        {
            Assert.Equal(ReadExamples("README.md"), ReadExamples("src/Lucinda/README.MD"));
            Assert.True(ReadExamples("README.md").Length >= 10);
        }

        /// <summary>The examples for key transparency are long enough to contain mistakes that a compiler does not find. So there are tests that run exactly the same code.</summary>
        [Fact]
        public void ExamplesForKeyTransparency_AreTested()
        {
            string tested = Normalize(File.ReadAllText(Path.Combine(Repository, "tests/Lucinda.Tests/KeyTransparency/ReadmeExampleTests.cs")));
            Assert.All(ReadExamples("src/Lucinda.KeyTransparency/README.md"), example => Assert.Contains(Normalize(example), tested, StringComparison.Ordinal));

            static string Normalize(string code)
            {
                IEnumerable<string> lines = code.ReplaceLineEndings("\n").Split('\n').Select(line => line.Trim());
                return string.Join('\n', lines.Where(line => !line.StartsWith("using ", StringComparison.Ordinal) || !line.EndsWith(';')).Select(line => line.Replace("private static ", "static ", StringComparison.Ordinal))).Trim();
            }
        }

        private static string[] ReadExamples(string file)
        {
            string text = File.ReadAllText(Path.Combine(Repository, file)).ReplaceLineEndings("\n");
            return [.. CodeBlock().Matches(text).Select(match => match.Groups[1].Value)];
        }

        [GeneratedRegex("```csharp\n(.*?)```", RegexOptions.Singleline)]
        private static partial Regex CodeBlock();
    }
}
