using Microsoft.Win32;

namespace BioLock.Desktop.Services;

public interface IFilePickerService
{
    string? PickExecutableFile();
}

public sealed class WpfFilePickerService : IFilePickerService
{
    public string? PickExecutableFile()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select Application Executable",
            Filter = "Windows Applications (*.exe)|*.exe",
            CheckFileExists = true,
            Multiselect = false
        };

        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }
}
