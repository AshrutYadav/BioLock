using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using BioLock.Desktop.Services;
using BioLock.Desktop.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Wpf.Ui.Controls;

namespace BioLock.Desktop.Views;

public partial class UnlockPromptWindow : FluentWindow
{
    private readonly UnlockPromptViewModel _viewModel;

    public UnlockPromptWindow(UnlockPromptViewModel viewModel)
    {
        _viewModel = viewModel;
        DataContext = viewModel;
        InitializeComponent();

        _viewModel.Completed += (_, succeeded) =>
        {
            PinPasswordBox.Password = string.Empty;
            MasterPasswordBox.Password = string.Empty;
            DialogResult = succeeded;
            Close();
        };

        Loaded += async (_, _) =>
        {
            _viewModel.OwnerWindowHandle = new WindowInteropHelper(this).Handle;
            await _viewModel.InitializeAsync().ConfigureAwait(true);

            if (_viewModel.IsPinEnabled)
            {
                PinPasswordBox.Focus();
            }
            else if (_viewModel.IsPasswordEnabled)
            {
                MasterPasswordBox.Focus();
            }
        };
    }

    private void OnPinChanged(object sender, RoutedEventArgs e)
    {
        if (sender is Wpf.Ui.Controls.PasswordBox box)
        {
            _viewModel.PinInput = box.Password;
        }
    }

    private void OnPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is Wpf.Ui.Controls.PasswordBox box)
        {
            _viewModel.PasswordInput = box.Password;
        }
    }

    private async void OnPinPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key is Key.Enter or Key.Return && !_viewModel.IsBusy && _viewModel.SubmitPinCommand.CanExecute(null))
        {
            e.Handled = true;
            await _viewModel.SubmitPinCommand.ExecuteAsync(null).ConfigureAwait(true);
            if (IsLoaded && DialogResult is null)
            {
                PinPasswordBox.Password = string.Empty;
            }
        }
    }

    private async void OnPasswordPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key is Key.Enter or Key.Return && !_viewModel.IsBusy && _viewModel.SubmitPasswordCommand.CanExecute(null))
        {
            e.Handled = true;
            await _viewModel.SubmitPasswordCommand.ExecuteAsync(null).ConfigureAwait(true);
            if (IsLoaded && DialogResult is null)
            {
                MasterPasswordBox.Password = string.Empty;
            }
        }
    }
}

public sealed class WpfUnlockPromptService(IServiceProvider serviceProvider) : IUnlockPromptService
{
    public Task<bool> PromptForUnlockAsync(string targetDisplayName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        UnlockPromptViewModel vm = serviceProvider.GetRequiredService<UnlockPromptViewModel>();
        vm.TargetDisplayName = string.IsNullOrWhiteSpace(targetDisplayName) ? "BioLock" : targetDisplayName;

        var window = new UnlockPromptWindow(vm);
        if (Application.Current?.MainWindow is { IsVisible: true } main)
        {
            window.Owner = main;
            window.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        }

        bool? result = window.ShowDialog();
        return Task.FromResult(result == true);
    }
}
