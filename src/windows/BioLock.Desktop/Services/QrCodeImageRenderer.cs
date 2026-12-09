using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using BioLock.Protocol.Companion;

namespace BioLock.Desktop.Services;

/// <summary>
/// Renders a crisp black-on-white <see cref="QrCodeMatrix"/> bitmap with a 4-module quiet zone for camera scanning.
/// </summary>
public static class QrCodeImageRenderer
{
    public static BitmapSource Render(QrCodeMatrix matrix, int targetPixelSize = 240, int quietZoneModules = 4)
    {
        ArgumentNullException.ThrowIfNull(matrix);

        int totalModules = matrix.Size + (quietZoneModules * 2);
        int modulePixels = Math.Max(2, targetPixelSize / totalModules);
        int imageSize = totalModules * modulePixels;

        var pixels = new byte[imageSize * imageSize];
        Array.Fill(pixels, (byte)255); // White background + quiet zone

        for (int r = 0; r < matrix.Size; r++)
        {
            for (int c = 0; c < matrix.Size; c++)
            {
                if (!matrix.GetModule(r, c))
                {
                    continue;
                }

                int startY = (r + quietZoneModules) * modulePixels;
                int startX = (c + quietZoneModules) * modulePixels;

                for (int dy = 0; dy < modulePixels; dy++)
                {
                    int rowOffset = (startY + dy) * imageSize;
                    for (int dx = 0; dx < modulePixels; dx++)
                    {
                        pixels[rowOffset + startX + dx] = 0;
                    }
                }
            }
        }

        var bitmap = new WriteableBitmap(imageSize, imageSize, 96, 96, PixelFormats.Gray8, null);
        bitmap.WritePixels(new Int32Rect(0, 0, imageSize, imageSize), pixels, imageSize, 0);
        bitmap.Freeze();
        return bitmap;
    }
}
