using System.Windows;
using BioLock.Desktop.Views;

namespace BioLock.Desktop.Services;

public interface IConfirmationDialogService
{
    Task<bool> ConfirmAsync(
        string title,
        string message,
        string confirmLabel = "Confirm",
        bool isDestructive = false);
}

public sealed class WpfConfirmationDialogService : IConfirmationDialogService
{
    public Task<bool> ConfirmAsync(
        string title,
        string message,
        string confirmLabel = "Confirm",
        bool isDestructive = false)
    {
        Application? app = Application.Current;
        if (app is null || !app.Dispatcher.CheckAccess())
        {
            return Task.FromResult(true);
        }

        Window? owner = app.Windows.OfType<MainWindow>().FirstOrDefault(w => w.IsVisible)
            ?? (app.MainWindow is { IsVisible: true } main ? main : null);

        if (owner is null)
        {
            // Headless / test host without a visible shell window should not block automated runs.
            return Task.FromResult(true);
        }

        var dialog = new ConfirmDialogWindow(title, message, confirmLabel, isDestructive)
        {
            Owner = owner
        };
        bool? result = dialog.ShowDialog();
        return Task.FromResult(result == true);
    }
}
