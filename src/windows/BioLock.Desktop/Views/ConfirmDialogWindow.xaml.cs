using System.Windows;
using System.Windows.Media;
using Wpf.Ui.Controls;

namespace BioLock.Desktop.Views;

public partial class ConfirmDialogWindow : FluentWindow
{
    public ConfirmDialogWindow(string title, string message, string confirmLabel, bool isDestructive)
    {
        InitializeComponent();
        TitleText.Text = title;
        MessageText.Text = message;
        ConfirmButton.Content = confirmLabel;

        if (isDestructive)
        {
            ConfirmButton.Style = (Style)FindResource("BioDangerButtonStyle");
            IconWell.Background = (Brush)FindResource("BioDangerSubtleBrush");
            DialogIcon.Foreground = (Brush)FindResource("BioDangerBrush");
            DialogIcon.Symbol = SymbolRegular.Delete24;
        }
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
