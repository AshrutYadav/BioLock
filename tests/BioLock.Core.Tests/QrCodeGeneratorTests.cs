using System.Text.Json;
using BioLock.Protocol.Companion;
using Xunit;

namespace BioLock.Core.Tests;

public sealed class QrCodeGeneratorTests
{
    [Fact]
    public void Generate_ProducesValidFinderTimingAndDarkModuleStructure()
    {
        var payload = new CompanionPairingQrPayload(
            Version: "1.0",
            SessionId: Guid.NewGuid(),
            HostId: "9E6520F793DCFF60",
            HostName: "WORKSTATION-WIN11",
            Addresses: ["192.168.1.42"],
            Port: 47831,
            PairingToken: "AbCdEfGhIjKlMnOpQrStUvWx",
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(3),
            CertFingerprint: new string('A', 64));

        string json = JsonSerializer.Serialize(payload);
        QrCodeMatrix matrix = QrCodeGenerator.Generate(json);

        Assert.InRange(matrix.Version, 7, 20);
        Assert.Equal((matrix.Version * 4) + 17, matrix.Size);
        Assert.InRange(matrix.MaskPattern, 0, 7);

        // Verify three 7x7 finder patterns (outer 7x7 border dark, inner 5x5 white ring, 3x3 dark core)
        AssertFinder(matrix, 0, 0);
        AssertFinder(matrix, 0, matrix.Size - 7);
        AssertFinder(matrix, matrix.Size - 7, 0);

        // Verify timing patterns (row 6 and col 6 between separators)
        for (int i = 8; i < matrix.Size - 8; i++)
        {
            bool expectedDark = i % 2 == 0;
            Assert.Equal(expectedDark, matrix.GetModule(6, i));
            Assert.Equal(expectedDark, matrix.GetModule(i, 6));
        }

        // ISO dark module always at (size - 8, 8)
        Assert.True(matrix.GetModule(matrix.Size - 8, 8));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-json")]
    [InlineData("{}")]
    [InlineData("{\"version\":\"2.0\",\"sessionId\":\"00000000-0000-0000-0000-000000000001\",\"hostId\":\"H\",\"addresses\":[\"192.168.1.2\"],\"port\":47831,\"pairingToken\":\"tok\"}")]
    [InlineData("{\"version\":\"1.0\",\"sessionId\":\"00000000-0000-0000-0000-000000000000\",\"hostId\":\"H\",\"addresses\":[\"192.168.1.2\"],\"port\":47831,\"pairingToken\":\"tok\"}")]
    [InlineData("{\"version\":\"1.0\",\"sessionId\":\"00000000-0000-0000-0000-000000000001\",\"hostId\":\"H\",\"addresses\":[],\"port\":47831,\"pairingToken\":\"tok\"}")]
    [InlineData("{\"version\":\"1.0\",\"sessionId\":\"00000000-0000-0000-0000-000000000001\",\"hostId\":\"H\",\"addresses\":[\"192.168.1.2\"],\"port\":0,\"pairingToken\":\"tok\"}")]
    public void TryParseQrPayload_RejectsInvalidOrMalformedPayloads(string raw)
    {
        bool ok = CompanionPayloadFormatter.TryParseQrPayload(raw, out CompanionPairingQrPayload? parsed, out string? error);
        Assert.False(ok);
        Assert.Null(parsed);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void TryParseQrPayload_RoundTripsSerializedPairingPayload()
    {
        Guid sessionId = Guid.NewGuid();
        var original = new CompanionPairingQrPayload(
            "1.0",
            sessionId,
            "HOST1234",
            "MyPC",
            ["192.168.1.50"],
            47831,
            "token1234567890",
            new DateTimeOffset(2026, 12, 6, 18, 0, 0, TimeSpan.Zero),
            "FINGERPRINTHEX");

        string json = JsonSerializer.Serialize(original);
        Assert.True(CompanionPayloadFormatter.TryParseQrPayload(json, out CompanionPairingQrPayload? decoded, out string? error));
        Assert.Null(error);
        Assert.NotNull(decoded);
        Assert.Equal(sessionId, decoded!.SessionId);
        Assert.Equal("HOST1234", decoded.HostId);
        Assert.Equal(47831, decoded.Port);
        Assert.Equal("FINGERPRINTHEX", decoded.CertFingerprint);
    }

    private static void AssertFinder(QrCodeMatrix m, int topRow, int leftCol)
    {
        for (int r = 0; r < 7; r++)
        {
            for (int c = 0; c < 7; c++)
            {
                bool onOuterRing = r is 0 or 6 || c is 0 or 6;
                bool inCenter3x3 = r is >= 2 and <= 4 && c is >= 2 and <= 4;
                Assert.Equal(onOuterRing || inCenter3x3, m.GetModule(topRow + r, leftCol + c));
            }
        }
    }
}
