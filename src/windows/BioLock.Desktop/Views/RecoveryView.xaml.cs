using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using BioLock.Desktop.ViewModels;

namespace BioLock.Desktop.Views;

public partial class RecoveryView : UserControl
{
    public RecoveryView()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            if (Vm is not null && Window.GetWindow(this) is { } win)
            {
                Vm.OwnerWindowHandle = new WindowInteropHelper(win).Handle;
            }
        };
    }

    private RecoveryViewModel? Vm => DataContext as RecoveryViewModel;

    private void OnGenerationPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.CurrentPasswordForGeneration = box.Password;
    }

    private void OnRecoveryNewPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.NewPassword = box.Password;
    }

    private void OnRecoveryConfirmPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.ConfirmNewPassword = box.Password;
    }

    private void OnClearGenerationPasswordBox(object sender, RoutedEventArgs e)
    {
        GenerationPasswordBox.Password = string.Empty;
    }

    private void OnClearRecoveryPasswordBoxes(object sender, RoutedEventArgs e)
    {
        RecoveryNewPasswordBox.Password = string.Empty;
        RecoveryConfirmPasswordBox.Password = string.Empty;
    }

    private void OnCopyRecoveryMaterialClick(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        string text = Vm.BuildCopyableRecoveryText();
        if (!string.IsNullOrEmpty(text))
        {
            Clipboard.SetText(text);
        }
    }
}
