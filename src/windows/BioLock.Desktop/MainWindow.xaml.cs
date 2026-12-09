using BioLock.Desktop.ViewModels;
using Wpf.Ui.Controls;

namespace BioLock.Desktop;

public partial class MainWindow : FluentWindow
{
    public MainWindow(MainWindowViewModel viewModel)
    {
        DataContext = viewModel;
        InitializeComponent();
        Loaded += async (_, _) => await viewModel.InitializeCommand.ExecuteAsync(null).ConfigureAwait(true);
    }
}
