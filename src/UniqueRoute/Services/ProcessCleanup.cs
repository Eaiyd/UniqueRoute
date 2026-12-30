using System.Diagnostics;
using System.Runtime.InteropServices;

namespace UniqueRoute.Services;

/// <summary>
/// Manages a Windows Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so spawned
/// helper processes (tor.exe, ProxiFyre.exe) are terminated automatically even if
/// UniqueRoute crashes or is killed via Task Manager.
/// </summary>
public sealed class ProcessCleanup : IDisposable
{
    private const int JobObjectExtendedLimitInformationClass = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;

    private readonly LoggerService _logger;
    private IntPtr _jobHandle;
    private bool _disposed;

    public ProcessCleanup(LoggerService logger)
    {
        _logger = logger;
        InitializeJobObject();
    }

    private void InitializeJobObject()
    {
        if (!OperatingSystem.IsWindows()) return;

        try
        {
            _jobHandle = CreateJobObject(IntPtr.Zero, null);
            if (_jobHandle == IntPtr.Zero)
            {
                _logger.Warn($"CreateJobObject failed with Win32 error {Marshal.GetLastWin32Error()}.");
                return;
            }

            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            {
                BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
                {
                    LimitFlags = JobObjectLimitKillOnJobClose
                }
            };

            int length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
            IntPtr ptr = Marshal.AllocHGlobal(length);
            try
            {
                Marshal.StructureToPtr(info, ptr, false);
                if (!SetInformationJobObject(_jobHandle, JobObjectExtendedLimitInformationClass, ptr, (uint)length))
                {
                    _logger.Warn($"SetInformationJobObject failed with Win32 error {Marshal.GetLastWin32Error()}.");
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Job Object initialization warning: {ex.Message}");
        }
    }

    public void AttachProcess(Process? process)
    {
        if (process == null || _jobHandle == IntPtr.Zero || !OperatingSystem.IsWindows()) return;

        try
        {
            if (process.HasExited) return;
            if (!AssignProcessToJobObject(_jobHandle, process.Handle))
            {
                _logger.Warn($"Could not attach {process.ProcessName} (PID {process.Id}) to Job Object (Win32 {Marshal.GetLastWin32Error()}).");
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Failed attaching process to Job Object: {ex.Message}");
        }
    }

    /// <summary>
    /// Cleans up orphan tor.exe or ProxiFyre.exe processes previously launched from our own deps/ folder.
    /// Never touches an external Tor Browser instance or system-installed ProxiFyre outside deps/.
    /// </summary>
    public void CleanupOrphansFromDeps()
    {
        var depsRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "deps"));
        foreach (var procName in new[] { "tor", "ProxiFyre" })
        {
            Process[] procs;
            try
            {
                procs = Process.GetProcessesByName(procName);
            }
            catch
            {
                continue;
            }

            foreach (var p in procs)
            {
                try
                {
                    var exePath = p.MainModule?.FileName;
                    if (!string.IsNullOrEmpty(exePath) &&
                        exePath.StartsWith(depsRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.Warn($"Terminating orphan process {procName}.exe (PID {p.Id}) inside deps/.");
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(3000);
                    }
                }
                catch
                {
                    // Process may have exited or denied module inspection.
                }
                finally
                {
                    p.Dispose();
                }
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        if (_jobHandle != IntPtr.Zero)
        {
            try { CloseHandle(_jobHandle); } catch { }
            _jobHandle = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);
}
