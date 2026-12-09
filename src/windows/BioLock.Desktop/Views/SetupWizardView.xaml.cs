using System.Windows;
using System.Windows.Controls;
using BioLock.Desktop.ViewModels;

namespace BioLock.Desktop.Views;

public partial class SetupWizardView : UserControl
{
    public SetupWizardView()
    {
        InitializeComponent();
    }

    private SetupWizardViewModel? Vm => DataContext as SetupWizardViewModel;

    private void OnWizardPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.SetupPassword = box.Password;
    }

    private void OnWizardConfirmPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is Wpf.Ui.Controls.PasswordBox box) Vm.ConfirmSetupPassword = box.Password;
    }

    private void OnClearWizardPasswords(object sender, RoutedEventArgs e)
    {
        WizardPasswordBox.Password = string.Empty;
        WizardConfirmPasswordBox.Password = string.Empty;
    }
}
