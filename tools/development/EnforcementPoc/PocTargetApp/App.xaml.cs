using System.Diagnostics;
using System.IO;
using System.Windows;

namespace PocTargetApp;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var mode = e.Args.FirstOrDefault() ?? "normal";
        var logFile = e.Args.Skip(1).FirstOrDefault();

        if (mode == "child-launcher")
        {
            var exePath = Environment.ProcessPath!;
            var child = Process.Start(new ProcessStartInfo(exePath, logFile is null ? "normal" : $"normal \"{logFile}\"")
            {
                UseShellExecute = false
            });
            Log(logFile, $"LAUNCHER_SPAWNED_CHILD pid={child?.Id} ts={Stopwatch.GetTimestamp()}");
            Shutdown(0);
            return;
        }

        if (mode == "single-instance")
        {
            const string mutexName = "Local\\BioLockPocSingleInstanceMutex";
            const string eventName = "Local\\BioLockPocOpenSecondWindowEvent";
            var mutex = new Mutex(true, mutexName, out bool createdNew);
            if (!createdNew)
            {
                try
                {
                    using var evt = EventWaitHandle.OpenExisting(eventName);
                    evt.Set();
                    Log(logFile, $"SECONDARY_HANDOFF pid={Environment.ProcessId} ts={Stopwatch.GetTimestamp()}");
                }
                catch (Exception ex)
                {
                    Log(logFile, $"SECONDARY_ERROR {ex.GetType().Name}: {ex.Message}");
                }
                mutex.Dispose();
                Shutdown(0);
                return;
            }

            var signal = new EventWaitHandle(false, EventResetMode.AutoReset, eventName);
            var window1 = new MainWindow(mode, logFile);
            window1.Show();

            _ = Task.Run(() =>
            {
                if (signal.WaitOne(TimeSpan.FromSeconds(10)))
                {
                    Dispatcher.Invoke(() =>
                    {
                        var window2 = new MainWindow("handoff-window", logFile);
                        window2.Show();
                    });
                }
                signal.Dispose();
                mutex.Dispose();
            });
            return;
        }

        var window = new MainWindow(mode, logFile);
        window.Show();
    }

    internal static void Log(string? path, string line)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        for (int i = 0; i < 5; i++)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                using var sw = new StreamWriter(fs);
                sw.WriteLine(line);
                return;
            }
            catch (IOException)
            {
                Thread.Sleep(5);
            }
        }
    }
}
