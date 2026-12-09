using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;

namespace PocTargetApp;

public partial class MainWindow : Window
{
    private readonly string _mode;
    private readonly string? _logFile;
    private int _heartbeatCount;

    public MainWindow(string mode, string? logFile)
    {
        _mode = mode;
        _logFile = logFile;
        InitializeComponent();

        Title = $"PocTargetApp ({Environment.ProcessId}) [{mode}]";
        Loaded += OnLoaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        App.Log(_logFile, $"TARGET_LOADED pid={Environment.ProcessId} ts={Stopwatch.GetTimestamp()}");

        if (_mode == "self-reopen")
        {
            StateChanged += (_, _) =>
            {
                if (WindowState == WindowState.Minimized)
                {
                    WindowState = WindowState.Normal;
                    Activate();
                    App.Log(_logFile, $"TARGET_RESTORED_SELF pid={Environment.ProcessId} ts={Stopwatch.GetTimestamp()}");
                }
            };
        }

        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(50) };
        timer.Tick += (_, _) =>
        {
            _heartbeatCount++;
            HeartbeatText.Text = $"PID {Environment.ProcessId} Heartbeat: {_heartbeatCount}";
            if (_heartbeatCount == 1)
            {
                App.Log(_logFile, $"TARGET_FIRST_TICK pid={Environment.ProcessId} ts={Stopwatch.GetTimestamp()}");
            }
        };
        timer.Start();
    }
}
