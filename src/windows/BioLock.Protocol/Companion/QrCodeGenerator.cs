using System.Text;

namespace BioLock.Protocol.Companion;

/// <summary>
/// Represents a generated QR code module matrix (row-major, true = dark module).
/// </summary>
public sealed class QrCodeMatrix
{
    private readonly bool[,] _modules;

    internal QrCodeMatrix(int version, int maskPattern, bool[,] modules)
    {
        Version = version;
        MaskPattern = maskPattern;
        Size = modules.GetLength(0);
        _modules = modules;
    }

    public int Version { get; }
    public int MaskPattern { get; }
    public int Size { get; }

    public bool GetModule(int row, int column) => _modules[row, column];
}

/// <summary>
/// Pure ISO/IEC 18004 Byte-mode QR code generator (Versions 1–20, Error Correction Level M).
/// </summary>
public static class QrCodeGenerator
{
    private readonly record struct VersionSpec(
        int Version,
        int TotalCodewords,
        int EcCodewordsPerBlock,
        int Group1Blocks,
        int Group1DataCodewords,
        int Group2Blocks,
        int Group2DataCodewords)
    {
        public int TotalDataCodewords => (Group1Blocks * Group1DataCodewords) + (Group2Blocks * Group2DataCodewords);
    }

    // ISO/IEC 18004 Table 9 — Error Correction Level M (Versions 1 to 20)
    private static readonly VersionSpec[] LevelMSpecs =
    [
        new(1, 26, 10, 1, 16, 0, 0),
        new(2, 44, 16, 1, 28, 0, 0),
        new(3, 70, 26, 1, 44, 0, 0),
        new(4, 100, 18, 2, 32, 0, 0),
        new(5, 134, 24, 2, 43, 0, 0),
        new(6, 172, 16, 4, 27, 0, 0),
        new(7, 196, 18, 4, 31, 0, 0),
        new(8, 242, 22, 2, 38, 2, 39),
        new(9, 292, 22, 3, 36, 2, 37),
        new(10, 346, 26, 4, 43, 1, 44),
        new(11, 404, 30, 1, 50, 4, 51),
        new(12, 466, 22, 6, 36, 2, 37),
        new(13, 532, 22, 8, 37, 1, 38),
        new(14, 581, 24, 4, 40, 5, 41),
        new(15, 655, 24, 5, 41, 5, 42),
        new(16, 733, 28, 7, 45, 3, 46),
        new(17, 815, 28, 10, 46, 1, 47),
        new(18, 901, 26, 9, 43, 4, 44),
        new(19, 991, 26, 3, 44, 11, 45),
        new(20, 1085, 26, 3, 41, 13, 42)
    ];

    public static QrCodeMatrix Generate(string content)
    {
        ArgumentException.ThrowIfNullOrEmpty(content);
        byte[] utf8 = Encoding.UTF8.GetBytes(content);
        VersionSpec spec = SelectVersion(utf8.Length);

        byte[] dataCodewords = EncodeByteModeData(utf8, spec);
        byte[] finalCodewords = InterleaveAndAddReedSolomon(dataCodewords, spec);

        int size = (spec.Version * 4) + 17;
        var isFunction = new bool[size, size];
        var baseModules = new bool[size, size];

        DrawFunctionPatterns(spec.Version, size, baseModules, isFunction);
        DrawCodewords(finalCodewords, size, baseModules, isFunction);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestMatrix = null;

        for (int mask = 0; mask < 8; mask++)
        {
            var candidate = (bool[,])baseModules.Clone();
            ApplyMask(mask, size, candidate, isFunction);
            DrawFormatBits(mask, size, candidate);
            int penalty = ComputePenaltyScore(candidate, size);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestMask = mask;
                bestMatrix = candidate;
            }
        }

        return new QrCodeMatrix(spec.Version, bestMask, bestMatrix!);
    }

    private static VersionSpec SelectVersion(int payloadByteCount)
    {
        foreach (VersionSpec spec in LevelMSpecs)
        {
            int charCountBits = spec.Version <= 9 ? 8 : 16;
            int totalDataBits = spec.TotalDataCodewords * 8;
            int requiredBits = 4 + charCountBits + (payloadByteCount * 8);
            if (requiredBits <= totalDataBits)
            {
                return spec;
            }
        }

        throw new ArgumentException($"QR payload ({payloadByteCount} bytes) exceeds Version 20 Level M capacity.");
    }

    private static byte[] EncodeByteModeData(byte[] payload, VersionSpec spec)
    {
        int capacityBits = spec.TotalDataCodewords * 8;
        int charCountBits = spec.Version <= 9 ? 8 : 16;

        var bits = new List<bool>(capacityBits);
        AppendBits(0b0100, 4, bits); // Byte mode indicator
        AppendBits(payload.Length, charCountBits, bits);
        foreach (byte b in payload)
        {
            AppendBits(b, 8, bits);
        }

        // Terminator (up to 4 zero bits)
        int terminator = Math.Min(4, capacityBits - bits.Count);
        for (int i = 0; i < terminator; i++)
        {
            bits.Add(false);
        }

        // Pad to byte boundary
        while (bits.Count % 8 != 0)
        {
            bits.Add(false);
        }

        var result = new byte[spec.TotalDataCodewords];
        int byteCount = bits.Count / 8;
        for (int i = 0; i < byteCount; i++)
        {
            byte val = 0;
            for (int bit = 0; bit < 8; bit++)
            {
                if (bits[(i * 8) + bit])
                {
                    val |= (byte)(1 << (7 - bit));
                }
            }
            result[i] = val;
        }

        // Pad remaining bytes with alternating 0xEC, 0x11
        bool useEc = true;
        for (int i = byteCount; i < result.Length; i++)
        {
            result[i] = useEc ? (byte)0xEC : (byte)0x11;
            useEc = !useEc;
        }

        return result;
    }

    private static byte[] InterleaveAndAddReedSolomon(byte[] data, VersionSpec spec)
    {
        int totalBlocks = spec.Group1Blocks + spec.Group2Blocks;
        byte[][] dataBlocks = new byte[totalBlocks][];
        byte[][] ecBlocks = new byte[totalBlocks][];
        byte[] divisor = ComputeReedSolomonDivisor(spec.EcCodewordsPerBlock);

        int offset = 0;
        for (int i = 0; i < totalBlocks; i++)
        {
            int blockLen = i < spec.Group1Blocks ? spec.Group1DataCodewords : spec.Group2DataCodewords;
            byte[] block = new byte[blockLen];
            Buffer.BlockCopy(data, offset, block, 0, blockLen);
            offset += blockLen;
            dataBlocks[i] = block;
            ecBlocks[i] = ComputeReedSolomonRemainder(block, divisor);
        }

        var output = new byte[spec.TotalCodewords];
        int outIdx = 0;
        int maxDataLen = Math.Max(spec.Group1DataCodewords, spec.Group2DataCodewords);
        for (int col = 0; col < maxDataLen; col++)
        {
            for (int b = 0; b < totalBlocks; b++)
            {
                if (col < dataBlocks[b].Length)
                {
                    output[outIdx++] = dataBlocks[b][col];
                }
            }
        }

        for (int col = 0; col < spec.EcCodewordsPerBlock; col++)
        {
            for (int b = 0; b < totalBlocks; b++)
            {
                output[outIdx++] = ecBlocks[b][col];
            }
        }

        return output;
    }

    private static byte[] ComputeReedSolomonDivisor(int degree)
    {
        byte[] result = new byte[degree];
        result[degree - 1] = 1;
        byte root = 1;

        for (int i = 0; i < degree; i++)
        {
            for (int j = 0; j < degree; j++)
            {
                result[j] = MultiplyGf256(result[j], root);
                if (j + 1 < degree)
                {
                    result[j] ^= result[j + 1];
                }
            }
            root = MultiplyGf256(root, 0x02);
        }

        return result;
    }

    private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] divisor)
    {
        byte[] remainder = new byte[divisor.Length];
        foreach (byte b in data)
        {
            byte factor = (byte)(b ^ remainder[0]);
            Buffer.BlockCopy(remainder, 1, remainder, 0, remainder.Length - 1);
            remainder[^1] = 0;
            for (int i = 0; i < remainder.Length; i++)
            {
                remainder[i] ^= MultiplyGf256(divisor[i], factor);
            }
        }

        return remainder;
    }

    private static byte MultiplyGf256(byte x, byte y)
    {
        int z = 0;
        for (int bit = 7; bit >= 0; bit--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> bit) & 1) * x;
        }
        return (byte)z;
    }

    private static void DrawFunctionPatterns(int version, int size, bool[,] modules, bool[,] isFunction)
    {
        // Timing patterns
        for (int i = 0; i < size; i++)
        {
            bool dark = i % 2 == 0;
            SetFunctionModule(6, i, dark, modules, isFunction);
            SetFunctionModule(i, 6, dark, modules, isFunction);
        }

        // Three 7x7 finder patterns + 1-module white separators
        DrawFinderPattern(3, 3, size, modules, isFunction);
        DrawFinderPattern(size - 4, 3, size, modules, isFunction);
        DrawFinderPattern(3, size - 4, size, modules, isFunction);

        // Alignment patterns
        int[] centers = GetAlignmentPatternPositions(version, size);
        for (int i = 0; i < centers.Length; i++)
        {
            for (int j = 0; j < centers.Length; j++)
            {
                if ((i == 0 && j == 0) ||
                    (i == 0 && j == centers.Length - 1) ||
                    (i == centers.Length - 1 && j == 0))
                {
                    continue;
                }
                DrawAlignmentPattern(centers[i], centers[j], modules, isFunction);
            }
        }

        // Reserve format info cells (and dark module)
        for (int i = 0; i <= 5; i++)
        {
            SetFunctionModule(8, i, false, modules, isFunction);
            SetFunctionModule(i, 8, false, modules, isFunction);
        }
        SetFunctionModule(8, 7, false, modules, isFunction);
        SetFunctionModule(8, 8, false, modules, isFunction);
        SetFunctionModule(7, 8, false, modules, isFunction);
        for (int i = size - 8; i < size; i++)
        {
            SetFunctionModule(8, i, false, modules, isFunction);
        }
        for (int i = size - 7; i < size; i++)
        {
            SetFunctionModule(i, 8, false, modules, isFunction);
        }
        SetFunctionModule(size - 8, 8, true, modules, isFunction); // Dark module

        if (version >= 7)
        {
            DrawVersionBits(version, size, modules, isFunction);
        }
    }

    private static void DrawFinderPattern(int centerRow, int centerCol, int size, bool[,] modules, bool[,] isFunction)
    {
        for (int dr = -4; dr <= 4; dr++)
        {
            for (int dc = -4; dc <= 4; dc++)
            {
                int r = centerRow + dr;
                int c = centerCol + dc;
                if (r < 0 || r >= size || c < 0 || c >= size)
                {
                    continue;
                }
                int dist = Math.Max(Math.Abs(dr), Math.Abs(dc));
                bool dark = dist is not (2 or 4);
                SetFunctionModule(r, c, dark, modules, isFunction);
            }
        }
    }

    private static void DrawAlignmentPattern(int centerRow, int centerCol, bool[,] modules, bool[,] isFunction)
    {
        for (int dr = -2; dr <= 2; dr++)
        {
            for (int dc = -2; dc <= 2; dc++)
            {
                bool dark = Math.Max(Math.Abs(dr), Math.Abs(dc)) != 1;
                SetFunctionModule(centerRow + dr, centerCol + dc, dark, modules, isFunction);
            }
        }
    }

    private static int[] GetAlignmentPatternPositions(int version, int size)
    {
        if (version == 1)
        {
            return [];
        }

        int numAlign = (version / 7) + 2;
        int step = (version == 32)
            ? 26
            : (((version * 4) + (numAlign * 2) + 1) / ((numAlign * 2) - 2)) * 2;

        var result = new int[numAlign];
        result[0] = 6;
        for (int i = numAlign - 1, pos = size - 7; i >= 1; i--, pos -= step)
        {
            result[i] = pos;
        }
        return result;
    }

    private static void DrawFormatBits(int maskPattern, int size, bool[,] modules)
    {
        // Level M binary = 00
        int data = (0b00 << 3) | maskPattern;
        int rem = data;
        for (int i = 0; i < 10; i++)
        {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        int bits = ((data << 10) | rem) ^ 0x5412;

        for (int i = 0; i <= 5; i++)
        {
            modules[8, i] = GetBit(bits, i);
        }
        modules[8, 7] = GetBit(bits, 6);
        modules[8, 8] = GetBit(bits, 7);
        modules[7, 8] = GetBit(bits, 8);
        for (int i = 9; i < 15; i++)
        {
            modules[14 - i, 8] = GetBit(bits, i);
        }

        for (int i = 0; i < 8; i++)
        {
            modules[8, size - 1 - i] = GetBit(bits, i);
        }
        for (int i = 8; i < 15; i++)
        {
            modules[size - 15 + i, 8] = GetBit(bits, i);
        }
        modules[size - 8, 8] = true;
    }

    private static void DrawVersionBits(int version, int size, bool[,] modules, bool[,] isFunction)
    {
        int rem = version;
        for (int i = 0; i < 12; i++)
        {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        int bits = (version << 12) | rem;

        for (int i = 0; i < 18; i++)
        {
            bool bit = GetBit(bits, i);
            int a = size - 11 + (i % 3);
            int b = i / 3;
            SetFunctionModule(a, b, bit, modules, isFunction);
            SetFunctionModule(b, a, bit, modules, isFunction);
        }
    }

    private static void DrawCodewords(byte[] codewords, int size, bool[,] modules, bool[,] isFunction)
    {
        int bitIdx = 0;
        int totalBits = codewords.Length * 8;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
            {
                right = 5;
            }

            for (int vert = 0; vert < size; vert++)
            {
                for (int j = 0; j < 2; j++)
                {
                    int col = right - j;
                    bool upward = ((right + 1) & 2) == 0;
                    int row = upward ? size - 1 - vert : vert;
                    if (!isFunction[row, col] && bitIdx < totalBits)
                    {
                        modules[row, col] = ((codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                        bitIdx++;
                    }
                }
            }
        }
    }

    private static void ApplyMask(int mask, int size, bool[,] modules, bool[,] isFunction)
    {
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (isFunction[r, c])
                {
                    continue;
                }

                bool invert = mask switch
                {
                    0 => (r + c) % 2 == 0,
                    1 => r % 2 == 0,
                    2 => c % 3 == 0,
                    3 => (r + c) % 3 == 0,
                    4 => ((r / 2) + (c / 3)) % 2 == 0,
                    5 => ((r * c) % 2) + ((r * c) % 3) == 0,
                    6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
                    7 => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
                    _ => false
                };

                if (invert)
                {
                    modules[r, c] = !modules[r, c];
                }
            }
        }
    }

    private static int ComputePenaltyScore(bool[,] modules, int size)
    {
        int penalty = 0;

        // N1: 5+ consecutive same-color modules in rows and columns
        for (int i = 0; i < size; i++)
        {
            int runRow = 0;
            bool colorRow = false;
            int runCol = 0;
            bool colorCol = false;

            for (int j = 0; j < size; j++)
            {
                if (modules[i, j] == colorRow)
                {
                    runRow++;
                }
                else
                {
                    if (runRow >= 5) penalty += 3 + (runRow - 5);
                    colorRow = modules[i, j];
                    runRow = 1;
                }

                if (modules[j, i] == colorCol)
                {
                    runCol++;
                }
                else
                {
                    if (runCol >= 5) penalty += 3 + (runCol - 5);
                    colorCol = modules[j, i];
                    runCol = 1;
                }
            }

            if (runRow >= 5) penalty += 3 + (runRow - 5);
            if (runCol >= 5) penalty += 3 + (runCol - 5);
        }

        // N2: 2x2 blocks of same color
        for (int r = 0; r < size - 1; r++)
        {
            for (int c = 0; c < size - 1; c++)
            {
                bool m = modules[r, c];
                if (m == modules[r, c + 1] && m == modules[r + 1, c] && m == modules[r + 1, c + 1])
                {
                    penalty += 3;
                }
            }
        }

        // N3: 1:1:3:1:1 finder-like patterns in rows and columns
        for (int i = 0; i < size; i++)
        {
            for (int j = 0; j <= size - 11; j++)
            {
                if (MatchesFinderLike11(modules, i, j, horizontal: true)) penalty += 40;
                if (MatchesFinderLike11(modules, j, i, horizontal: false)) penalty += 40;
            }
        }

        // N4: dark module ratio deviation from 50%
        int darkCount = 0;
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (modules[r, c]) darkCount++;
            }
        }
        int total = size * size;
        int k = Math.Abs((darkCount * 20) - (total * 10)) / total;
        penalty += k * 10;

        return penalty;
    }

    private static bool MatchesFinderLike11(bool[,] m, int row, int col, bool horizontal)
    {
        bool Get(int offset) => horizontal ? m[row, col + offset] : m[row + offset, col];

        bool forward = !Get(0) && !Get(1) && !Get(2) && !Get(3) &&
                       Get(4) && !Get(5) && Get(6) && Get(7) && Get(8) && !Get(9) && Get(10);
        if (forward) return true;

        return Get(0) && !Get(1) && Get(2) && Get(3) && Get(4) && !Get(5) && Get(6) &&
               !Get(7) && !Get(8) && !Get(9) && !Get(10);
    }

    private static void SetFunctionModule(int row, int col, bool dark, bool[,] modules, bool[,] isFunction)
    {
        modules[row, col] = dark;
        isFunction[row, col] = true;
    }

    private static void AppendBits(int value, int bitCount, List<bool> dest)
    {
        for (int i = bitCount - 1; i >= 0; i--)
        {
            dest.Add(((value >> i) & 1) != 0);
        }
    }

    private static bool GetBit(int value, int bitIndex) => ((value >> bitIndex) & 1) != 0;
}
