using System.Windows;
using System.Windows.Controls;
using BioLock.Desktop.ViewModels;

namespace BioLock.Desktop.Views;

public partial class AuthenticationView : UserControl
{
    public AuthenticationView()
    {
        InitializeComponent();
    }

    private AuthenticationViewModel? Vm => DataContext as AuthenticationViewModel;

    private void OnCurrentPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.CurrentPassword = box.Password;
    }

    private void OnNewPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.NewPassword = box.Password;
    }

    private void OnConfirmPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.ConfirmPassword = box.Password;
    }

    private void OnCurrentCredentialForPinChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.CurrentCredentialForPin = box.Password;
    }

    private void OnNewPinChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.NewPin = box.Password;
    }

    private void OnConfirmPinChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.ConfirmPin = box.Password;
    }

    private void OnClearPasswordBoxesAfterClick(object sender, RoutedEventArgs e)
    {
        CurrentPasswordBox.Password = string.Empty;
        NewPasswordBox.Password = string.Empty;
        ConfirmPasswordBox.Password = string.Empty;
    }

    private void OnClearPinBoxesAfterClick(object sender, RoutedEventArgs e)
    {
        CurrentCredentialForPinBox.Password = string.Empty;
        NewPinBox.Password = string.Empty;
        ConfirmPinBox.Password = string.Empty;
    }

    private void OnCopyPairingPayloadClick(object sender, RoutedEventArgs e)
    {
        if (Vm is null || string.IsNullOrWhiteSpace(Vm.PairingQrPayloadText))
        {
            return;
        }

        Clipboard.SetText(Vm.PairingQrPayloadText);
        Vm.StatusMessage = "Pairing JSON payload copied to clipboard.";
    }
}
