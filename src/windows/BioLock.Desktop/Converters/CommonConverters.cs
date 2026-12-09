using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using BioLock.Core.Enums;

namespace BioLock.Desktop.Converters;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is Visibility.Visible;
}

public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is not Visibility.Visible;
}

public sealed class NullOrEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string s && !string.IsNullOrWhiteSpace(s) ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is null ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class CountToZeroVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is int count && count == 0 ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class RouteActiveTagConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string current && parameter is string target && string.Equals(current, target, StringComparison.OrdinalIgnoreCase)
            ? "Active"
            : "Inactive";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ProtectionStatusToTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value switch
        {
            ProtectionStatus.Locked => "Protected",
            ProtectionStatus.Unlocked => "Unlocked",
            ProtectionStatus.Suspended => "Awaiting Unlock",
            ProtectionStatus.MissingExecutable => "Executable Missing",
            ProtectionStatus.ElevationUnsupported => "Elevated (Unsupported)",
            ProtectionStatus.Disabled => "Disabled",
            _ => "Unknown"
        };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ProtectionStatusToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush LockedBrush = CreateFrozenBrush(0x35, 0xC9, 0x8A);
    private static readonly SolidColorBrush UnlockedBrush = CreateFrozenBrush(0x36, 0x9B, 0xFF);
    private static readonly SolidColorBrush WarningBrush = CreateFrozenBrush(0xF4, 0xB7, 0x40);
    private static readonly SolidColorBrush ErrorBrush = CreateFrozenBrush(0xF0, 0x64, 0x64);
    private static readonly SolidColorBrush MutedBrush = CreateFrozenBrush(0x73, 0x7C, 0x8C);

    private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value switch
        {
            ProtectionStatus.Locked => LockedBrush,
            ProtectionStatus.Unlocked => UnlockedBrush,
            ProtectionStatus.Suspended => WarningBrush,
            ProtectionStatus.MissingExecutable => ErrorBrush,
            ProtectionStatus.ElevationUnsupported => WarningBrush,
            ProtectionStatus.Disabled => MutedBrush,
            _ => MutedBrush
        };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ProtectionStatusToSubtleBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush LockedBg = CreateFrozenBrush(0x28, 0x35, 0xC9, 0x8A);
    private static readonly SolidColorBrush UnlockedBg = CreateFrozenBrush(0x28, 0x36, 0x9B, 0xFF);
    private static readonly SolidColorBrush WarningBg = CreateFrozenBrush(0x28, 0xF4, 0xB7, 0x40);
    private static readonly SolidColorBrush ErrorBg = CreateFrozenBrush(0x28, 0xF0, 0x64, 0x64);
    private static readonly SolidColorBrush MutedBg = CreateFrozenBrush(0x28, 0x73, 0x7C, 0x8C);

    private static SolidColorBrush CreateFrozenBrush(byte a, byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromArgb(a, r, g, b));
        brush.Freeze();
        return brush;
    }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value switch
        {
            ProtectionStatus.Locked => LockedBg,
            ProtectionStatus.Unlocked => UnlockedBg,
            ProtectionStatus.Suspended => WarningBg,
            ProtectionStatus.MissingExecutable => ErrorBg,
            ProtectionStatus.ElevationUnsupported => WarningBg,
            ProtectionStatus.Disabled => MutedBg,
            _ => MutedBg
        };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ExecutablePathToIconConverter : IValueConverter
{
    private static readonly ConcurrentDictionary<string, ImageSource?> IconCache = new(StringComparer.OrdinalIgnoreCase);

    public object? Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string path || string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        return IconCache.GetOrAdd(path, ExtractFrozenIcon);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static ImageSource? ExtractFrozenIcon(string executablePath)
    {
        try
        {
            if (!File.Exists(executablePath))
            {
                return null;
            }

            nint[] largeIcons = new nint[1];
            uint count = NativeIconMethods.ExtractIconExW(executablePath, 0, largeIcons, null, 1);
            if (count == 0 || largeIcons[0] == 0)
            {
                return null;
            }

            nint hIcon = largeIcons[0];
            try
            {
                BitmapSource source = Imaging.CreateBitmapSourceFromHIcon(
                    hIcon,
                    Int32Rect.Empty,
                    BitmapSizeOptions.FromEmptyOptions());
                source.Freeze();
                return source;
            }
            finally
            {
                _ = NativeIconMethods.DestroyIcon(hIcon);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ExternalException or NotSupportedException)
        {
            return null;
        }
    }
}

internal static partial class NativeIconMethods
{
    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint ExtractIconExW(
        string lpszFile,
        int nIconIndex,
        [Out] nint[]? phiconLarge,
        [Out] nint[]? phiconSmall,
        uint nIcons);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool DestroyIcon(nint hIcon);
}
