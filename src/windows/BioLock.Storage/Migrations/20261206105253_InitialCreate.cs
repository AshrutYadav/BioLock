using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BioLock.Storage.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AuthenticationSettings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    IsPasswordEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    IsPinEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    IsWindowsHelloEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    IsAndroidBiometricEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    FailedAttempts = table.Column<int>(type: "INTEGER", nullable: false),
                    LockoutUntilUtc = table.Column<long>(type: "INTEGER", nullable: true),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AuthenticationSettings", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "BackupCodeVerifiers",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    CodeIndex = table.Column<int>(type: "INTEGER", nullable: false),
                    ProtectedPayload = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Salt = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Iterations = table.Column<int>(type: "INTEGER", nullable: false),
                    IsConsumed = table.Column<bool>(type: "INTEGER", nullable: false),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    ConsumedAtUtc = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_BackupCodeVerifiers", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "CredentialVerifiers",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    MethodType = table.Column<int>(type: "INTEGER", nullable: false),
                    ProtectedPayload = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Salt = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Iterations = table.Column<int>(type: "INTEGER", nullable: false),
                    Version = table.Column<int>(type: "INTEGER", nullable: false),
                    IsActive = table.Column<bool>(type: "INTEGER", nullable: false),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CredentialVerifiers", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "PairedDevices",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    DeviceName = table.Column<string>(type: "TEXT", maxLength: 160, nullable: false),
                    DeviceIdentifier = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    PublicKeySubjectInfo = table.Column<byte[]>(type: "BLOB", nullable: false),
                    TrustStatus = table.Column<int>(type: "INTEGER", nullable: false),
                    PairedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    RevokedAtUtc = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_PairedDevices", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ProtectedApplications",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    DisplayName = table.Column<string>(type: "TEXT", maxLength: 260, nullable: false),
                    ExecutablePath = table.Column<string>(type: "TEXT", maxLength: 1024, nullable: false),
                    ExecutableSha256 = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true),
                    PublisherName = table.Column<string>(type: "TEXT", maxLength: 260, nullable: true),
                    IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    CurrentStatus = table.Column<int>(type: "INTEGER", nullable: false),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    LastUnlockedAtUtc = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProtectedApplications", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "RecoveryKeyVerifiers",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ProtectedPayload = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Salt = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Iterations = table.Column<int>(type: "INTEGER", nullable: false),
                    UserConfirmedStorage = table.Column<bool>(type: "INTEGER", nullable: false),
                    IsActive = table.Column<bool>(type: "INTEGER", nullable: false),
                    CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                    LastUsedAtUtc = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RecoveryKeyVerifiers", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityEvents",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    EventType = table.Column<int>(type: "INTEGER", nullable: false),
                    ProtectedApplicationId = table.Column<Guid>(type: "TEXT", nullable: true),
                    Summary = table.Column<string>(type: "TEXT", maxLength: 512, nullable: false),
                    Details = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: true),
                    Succeeded = table.Column<bool>(type: "INTEGER", nullable: false),
                    OccurredAtUtc = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityEvents", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "UserSettings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    IsInitialSetupCompleted = table.Column<bool>(type: "INTEGER", nullable: false),
                    LaunchAgentOnWindowsSignIn = table.Column<bool>(type: "INTEGER", nullable: false),
                    ShowSecurityNotifications = table.Column<bool>(type: "INTEGER", nullable: false),
                    HideSensitiveAppNamesInNotifications = table.Column<bool>(type: "INTEGER", nullable: false),
                    DefaultInAppInactivitySeconds = table.Column<int>(type: "INTEGER", nullable: false),
                    DefaultBackgroundInactivitySeconds = table.Column<int>(type: "INTEGER", nullable: false),
                    DefaultSystemInactivitySeconds = table.Column<int>(type: "INTEGER", nullable: false),
                    UpdatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UserSettings", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ApplicationRelockSettings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ProtectedApplicationId = table.Column<Guid>(type: "TEXT", nullable: false),
                    RelockOnSessionLock = table.Column<bool>(type: "INTEGER", nullable: false),
                    RelockOnAppExit = table.Column<bool>(type: "INTEGER", nullable: false),
                    InAppInactivitySeconds = table.Column<int>(type: "INTEGER", nullable: true),
                    BackgroundInactivitySeconds = table.Column<int>(type: "INTEGER", nullable: true),
                    SystemInactivitySeconds = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ApplicationRelockSettings", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ApplicationRelockSettings_ProtectedApplications_ProtectedApplicationId",
                        column: x => x.ProtectedApplicationId,
                        principalTable: "ProtectedApplications",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ApplicationRelockSettings_ProtectedApplicationId",
                table: "ApplicationRelockSettings",
                column: "ProtectedApplicationId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_BackupCodeVerifiers_CodeIndex_IsConsumed",
                table: "BackupCodeVerifiers",
                columns: new[] { "CodeIndex", "IsConsumed" });

            migrationBuilder.CreateIndex(
                name: "IX_CredentialVerifiers_MethodType_IsActive",
                table: "CredentialVerifiers",
                columns: new[] { "MethodType", "IsActive" });

            migrationBuilder.CreateIndex(
                name: "IX_PairedDevices_DeviceIdentifier",
                table: "PairedDevices",
                column: "DeviceIdentifier",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ProtectedApplications_ExecutablePath",
                table: "ProtectedApplications",
                column: "ExecutablePath",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ProtectedApplications_ExecutableSha256",
                table: "ProtectedApplications",
                column: "ExecutableSha256");

            migrationBuilder.CreateIndex(
                name: "IX_RecoveryKeyVerifiers_IsActive",
                table: "RecoveryKeyVerifiers",
                column: "IsActive");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityEvents_EventType",
                table: "SecurityEvents",
                column: "EventType");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityEvents_OccurredAtUtc",
                table: "SecurityEvents",
                column: "OccurredAtUtc");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ApplicationRelockSettings");

            migrationBuilder.DropTable(
                name: "AuthenticationSettings");

            migrationBuilder.DropTable(
                name: "BackupCodeVerifiers");

            migrationBuilder.DropTable(
                name: "CredentialVerifiers");

            migrationBuilder.DropTable(
                name: "PairedDevices");

            migrationBuilder.DropTable(
                name: "RecoveryKeyVerifiers");

            migrationBuilder.DropTable(
                name: "SecurityEvents");

            migrationBuilder.DropTable(
                name: "UserSettings");

            migrationBuilder.DropTable(
                name: "ProtectedApplications");
        }
    }
}
