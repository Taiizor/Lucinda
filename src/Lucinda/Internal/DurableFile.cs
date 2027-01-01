// <copyright file="DurableFile.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Lucinda.Internal
{
    /// <summary>
    /// Renames and deletes files so that the change is on the disk afterwards. <see cref="File.Move(string, string, bool)"/> leaves it to the operating system when that
    /// happens. After a power failure the old file could be back, and the keys in it would be used again.
    /// </summary>
    internal static class DurableFile
    {
        private const int ReplaceExisting = 1;
        private const int WriteThrough = 8;

        /// <summary>Gives a file a new name, and replaces the file that has this name.</summary>
        public static void Replace(string source, string destination)
        {
            if (OperatingSystem.IsWindows())
            {
                if (!MoveFileEx(GetWindowsPath(source), GetWindowsPath(destination), ReplaceExisting | WriteThrough))
                {
                    int error = Marshal.GetLastWin32Error();
                    throw new IOException(new Win32Exception(error).Message, unchecked((int)0x80070000) | error);
                }

                return;
            }

            File.Move(source, destination, overwrite: true);
            if (!OperatingSystem.IsBrowser())
            {
                FlushDirectory(Path.GetDirectoryName(Path.GetFullPath(destination))!);
            }
        }

        /// <summary>Creates a file that only the user of the process can read. On Windows, and with .NET 6, the directory decides who can.</summary>
        public static FileStream CreatePrivate(string path)
        {
            FileStreamOptions options = new()
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous,
            };
#if NET7_0_OR_GREATER
            if (HasUnixRights())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }
#endif
            return new FileStream(path, options);
        }

        /// <summary>Gives a file the same rights as another one.</summary>
        public static void CopyRights(string source, string destination)
        {
#if NET7_0_OR_GREATER
            if (HasUnixRights())
            {
                File.SetUnixFileMode(destination, File.GetUnixFileMode(source));
            }
#endif
        }

        /// <summary>Deletes a file, so that it does not come back after a power failure.</summary>
        public static void Delete(string path)
        {
            File.Delete(path);
            if (!OperatingSystem.IsWindows() && !OperatingSystem.IsBrowser())
            {
                FlushDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            }
        }

#if NET7_0_OR_GREATER
        [UnsupportedOSPlatformGuard("windows")]
        private static bool HasUnixRights()
        {
            return !OperatingSystem.IsWindows() && !OperatingSystem.IsBrowser();
        }
#endif

        /// <summary>Windows only takes paths of 260 and more characters with a prefix.</summary>
        private static string GetWindowsPath(string path)
        {
            string full = Path.GetFullPath(path);
            return full.Length < 260 || full.StartsWith(@"\\?\", StringComparison.Ordinal)
                ? full
                : full.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + full[2..] : @"\\?\" + full;
        }

        /// <summary>
        /// Writes the names of the files in a directory to the disk. Some file systems do not support that. SQLite ignores the error as well.
        /// </summary>
        private static void FlushDirectory(string path)
        {
            int descriptor = OpenFile(path, 0);
            if (descriptor >= 0)
            {
                _ = Flush(descriptor);
                _ = CloseFile(descriptor);
            }
        }

        [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileEx(string source, string destination, int flags);

        [DllImport("libc", EntryPoint = "open")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int OpenFile([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

        [DllImport("libc", EntryPoint = "fsync")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int Flush(int descriptor);

        [DllImport("libc", EntryPoint = "close")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
        private static extern int CloseFile(int descriptor);
    }
}
#endif
