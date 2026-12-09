using System.Runtime.InteropServices;
using BioLock.Core.Constants;
using Microsoft.Extensions.Hosting;

namespace BioLock.LogonService;

/// <summary>
/// Minimal Win32 Service Control Manager (SCM) host wrapper with zero external package dependencies.
/// </summary>
internal static class WindowsServiceRunner
{
    private const uint ServiceWin32OwnProcess = 0x00000010;
    private const uint ServiceStartPending = 0x00000002;
    private const uint ServiceRunning = 0x00000004;
    private const uint ServiceStopPending = 0x00000003;
    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceAcceptStop = 0x00000001;
    private const uint ServiceAcceptShutdown = 0x00000004;
    private const uint ServiceControlStop = 0x00000001;
    private const uint ServiceControlShutdown = 0x00000005;

    private delegate void ServiceMainCallback(uint argc, nint argv);
    private delegate uint ServiceControlHandlerEx(uint control, uint eventType, nint eventData, nint context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceTableEntry
    {
        public string? lpServiceName;
        public nint lpServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW(ServiceTableEntry[] lpServiceStartTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint RegisterServiceCtrlHandlerExW(
        string lpServiceName,
        ServiceControlHandlerEx lpHandlerProc,
        nint lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(nint hServiceStatus, ref ServiceStatus lpServiceStatus);

    private static IHost? _host;
    private static nint _statusHandle;
    private static ServiceControlHandlerEx? _ctrlHandler;
    private static ServiceMainCallback? _serviceMain;

    public static bool TryRunAsService(IHost host)
    {
        _host = host;
        _serviceMain = ServiceMain;

        var table = new ServiceTableEntry[]
        {
            new()
            {
                lpServiceName = BioLockConstants.LogonServiceName,
                lpServiceProc = Marshal.GetFunctionPointerForDelegate(_serviceMain)
            },
            new() { lpServiceName = null, lpServiceProc = 0 }
        };

        return StartServiceCtrlDispatcherW(table);
    }

    private static void ServiceMain(uint argc, nint argv)
    {
        _ctrlHandler = ControlHandler;
        _statusHandle = RegisterServiceCtrlHandlerExW(BioLockConstants.LogonServiceName, _ctrlHandler, 0);
        if (_statusHandle == 0 || _host is null)
        {
            return;
        }

        ReportState(ServiceStartPending, 0, 3000);
        try
        {
            _host.StartAsync().GetAwaiter().GetResult();
            ReportState(ServiceRunning, ServiceAcceptStop | ServiceAcceptShutdown, 0);
            _host.WaitForShutdownAsync().GetAwaiter().GetResult();
        }
        finally
        {
            ReportState(ServiceStopped, 0, 0);
        }
    }

    private static uint ControlHandler(uint control, uint eventType, nint eventData, nint context)
    {
        if (control is ServiceControlStop or ServiceControlShutdown)
        {
            ReportState(ServiceStopPending, 0, 5000);
            _ = _host?.StopAsync();
        }

        return 0;
    }

    private static void ReportState(uint state, uint controlsAccepted, uint waitHint)
    {
        if (_statusHandle == 0)
        {
            return;
        }

        var status = new ServiceStatus
        {
            dwServiceType = ServiceWin32OwnProcess,
            dwCurrentState = state,
            dwControlsAccepted = controlsAccepted,
            dwWin32ExitCode = 0,
            dwServiceSpecificExitCode = 0,
            dwCheckPoint = 0,
            dwWaitHint = waitHint
        };

        SetServiceStatus(_statusHandle, ref status);
    }
}
