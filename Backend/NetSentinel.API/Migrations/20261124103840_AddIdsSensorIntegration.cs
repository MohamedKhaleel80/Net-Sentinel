using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NetSentinel.API.Migrations
{
    /// <inheritdoc />
    public partial class AddIdsSensorIntegration : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ApplicationProtocol",
                table: "Alerts",
                type: "nvarchar(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Category",
                table: "Alerts",
                type: "nvarchar(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CommunityId",
                table: "Alerts",
                type: "nvarchar(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Engine",
                table: "Alerts",
                type: "nvarchar(50)",
                maxLength: 50,
                nullable: false,
                defaultValue: "snort");

            migrationBuilder.AddColumn<string>(
                name: "EngineVersion",
                table: "Alerts",
                type: "nvarchar(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "EventFingerprint",
                table: "Alerts",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ExternalEventId",
                table: "Alerts",
                type: "nvarchar(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "FlowId",
                table: "Alerts",
                type: "nvarchar(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "IngestedAt",
                table: "Alerts",
                type: "datetimeoffset",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "SensorId",
                table: "Alerts",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "SignatureId",
                table: "Alerts",
                type: "nvarchar(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "SignatureRevision",
                table: "Alerts",
                type: "nvarchar(20)",
                maxLength: 20,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "Sensors",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    SensorId = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                    Name = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    HostName = table.Column<string>(type: "nvarchar(255)", maxLength: 255, nullable: true),
                    Engine = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    EngineVersion = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    AgentVersion = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    MonitoringMode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    Status = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: false),
                    AgentStatus = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: true),
                    CaptureStatus = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: true),
                    SelectedInterfaceId = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    SelectedInterfaceName = table.Column<string>(type: "nvarchar(255)", maxLength: 255, nullable: true),
                    SelectedInterfaceDescription = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    CaptureInterface = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    DesiredInterfaceId = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    DesiredInterfaceSetAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    DesiredInterfaceSetByUserId = table.Column<int>(type: "int", nullable: true),
                    LastError = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: true),
                    LastErrorAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    LastHeartbeatAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    LastEventAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    LastCaptureEvidenceAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CaptureStartedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    PendingQueueCount = table.Column<long>(type: "bigint", nullable: false),
                    QueueCapacity = table.Column<long>(type: "bigint", nullable: false),
                    DeliveredEventCount = table.Column<long>(type: "bigint", nullable: false),
                    AlertsReceivedCount = table.Column<long>(type: "bigint", nullable: false),
                    EventsReceivedCount = table.Column<long>(type: "bigint", nullable: false),
                    PacketsCaptured = table.Column<long>(type: "bigint", nullable: true),
                    CaptureDrops = table.Column<long>(type: "bigint", nullable: true),
                    EventsPerMinute = table.Column<int>(type: "int", nullable: true),
                    RulesetVersion = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    InterfacesJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Sensors", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_EventFingerprint",
                table: "Alerts",
                column: "EventFingerprint",
                unique: true,
                filter: "[EventFingerprint] IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_IngestedAt",
                table: "Alerts",
                column: "IngestedAt");

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_SensorId",
                table: "Alerts",
                column: "SensorId");

            migrationBuilder.CreateIndex(
                name: "IX_Sensors_LastHeartbeatAtUtc",
                table: "Sensors",
                column: "LastHeartbeatAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_Sensors_SensorId",
                table: "Sensors",
                column: "SensorId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Sensors_Status",
                table: "Sensors",
                column: "Status");

            migrationBuilder.AddForeignKey(
                name: "FK_Alerts_Sensors_SensorId",
                table: "Alerts",
                column: "SensorId",
                principalTable: "Sensors",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_Alerts_Sensors_SensorId",
                table: "Alerts");

            migrationBuilder.DropTable(
                name: "Sensors");

            migrationBuilder.DropIndex(
                name: "IX_Alerts_EventFingerprint",
                table: "Alerts");

            migrationBuilder.DropIndex(
                name: "IX_Alerts_IngestedAt",
                table: "Alerts");

            migrationBuilder.DropIndex(
                name: "IX_Alerts_SensorId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "ApplicationProtocol",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "Category",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "CommunityId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "Engine",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "EngineVersion",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "EventFingerprint",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "ExternalEventId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "FlowId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "IngestedAt",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "SensorId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "SignatureId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "SignatureRevision",
                table: "Alerts");
        }
    }
}
