using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NetSentinel.API.Migrations
{
    /// <inheritdoc />
    public partial class AddCaptureAndAnalysis : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "CaptureArtifacts",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Kind = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    OriginalFileName = table.Column<string>(type: "nvarchar(255)", maxLength: 255, nullable: false),
                    StoredFileName = table.Column<string>(type: "nvarchar(255)", maxLength: 255, nullable: false),
                    RelativePath = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: false),
                    Sha256 = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    SizeBytes = table.Column<long>(type: "bigint", nullable: false),
                    OwnerUserId = table.Column<int>(type: "int", nullable: true),
                    SensorId = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    InterfaceId = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    InterfaceName = table.Column<string>(type: "nvarchar(255)", maxLength: 255, nullable: true),
                    CaptureFilter = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                    CaptureStartedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CaptureCompletedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CaptureArtifacts", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "AnalysisJobs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ArtifactId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    SensorId = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    ProgressMessage = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    Engine = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    EngineVersion = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    Error = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: true),
                    CancelRequested = table.Column<bool>(type: "bit", nullable: false),
                    RequestedByUserId = table.Column<int>(type: "int", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    StartedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CompletedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AnalysisJobs", x => x.Id);
                    table.ForeignKey(
                        name: "FK_AnalysisJobs_CaptureArtifacts_ArtifactId",
                        column: x => x.ArtifactId,
                        principalTable: "CaptureArtifacts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "CaptureJobs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    SensorId = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                    InterfaceId = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: false),
                    InterfaceName = table.Column<string>(type: "nvarchar(255)", maxLength: 255, nullable: false),
                    Filter = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                    MaxDurationSeconds = table.Column<int>(type: "int", nullable: false),
                    MaxBytes = table.Column<long>(type: "bigint", nullable: false),
                    Status = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    StopRequested = table.Column<bool>(type: "bit", nullable: false),
                    RequestedByUserId = table.Column<int>(type: "int", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    StartedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CompletedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    LastProgressAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    BytesWritten = table.Column<long>(type: "bigint", nullable: false),
                    Error = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: true),
                    ArtifactId = table.Column<Guid>(type: "uniqueidentifier", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CaptureJobs", x => x.Id);
                    table.ForeignKey(
                        name: "FK_CaptureJobs_CaptureArtifacts_ArtifactId",
                        column: x => x.ArtifactId,
                        principalTable: "CaptureArtifacts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "AnalysisResults",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    AnalysisJobId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ResultJson = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    AlertCount = table.Column<int>(type: "int", nullable: false),
                    HighCount = table.Column<int>(type: "int", nullable: false),
                    MediumCount = table.Column<int>(type: "int", nullable: false),
                    LowCount = table.Column<int>(type: "int", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AnalysisResults", x => x.Id);
                    table.ForeignKey(
                        name: "FK_AnalysisResults_AnalysisJobs_AnalysisJobId",
                        column: x => x.AnalysisJobId,
                        principalTable: "AnalysisJobs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AnalysisJobs_ArtifactId",
                table: "AnalysisJobs",
                column: "ArtifactId");

            migrationBuilder.CreateIndex(
                name: "IX_AnalysisJobs_RequestedByUserId",
                table: "AnalysisJobs",
                column: "RequestedByUserId");

            migrationBuilder.CreateIndex(
                name: "IX_AnalysisJobs_SensorId",
                table: "AnalysisJobs",
                column: "SensorId");

            migrationBuilder.CreateIndex(
                name: "IX_AnalysisJobs_Status_CreatedAt",
                table: "AnalysisJobs",
                columns: new[] { "Status", "CreatedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_AnalysisResults_AnalysisJobId",
                table: "AnalysisResults",
                column: "AnalysisJobId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CaptureArtifacts_CreatedAt",
                table: "CaptureArtifacts",
                column: "CreatedAt");

            migrationBuilder.CreateIndex(
                name: "IX_CaptureArtifacts_OwnerUserId",
                table: "CaptureArtifacts",
                column: "OwnerUserId");

            migrationBuilder.CreateIndex(
                name: "IX_CaptureArtifacts_OwnerUserId_Sha256",
                table: "CaptureArtifacts",
                columns: new[] { "OwnerUserId", "Sha256" });

            migrationBuilder.CreateIndex(
                name: "IX_CaptureJobs_ArtifactId",
                table: "CaptureJobs",
                column: "ArtifactId",
                unique: true,
                filter: "[ArtifactId] IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_CaptureJobs_CreatedAt",
                table: "CaptureJobs",
                column: "CreatedAt");

            migrationBuilder.CreateIndex(
                name: "IX_CaptureJobs_RequestedByUserId",
                table: "CaptureJobs",
                column: "RequestedByUserId");

            migrationBuilder.CreateIndex(
                name: "IX_CaptureJobs_SensorId_Status",
                table: "CaptureJobs",
                columns: new[] { "SensorId", "Status" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AnalysisResults");

            migrationBuilder.DropTable(
                name: "CaptureJobs");

            migrationBuilder.DropTable(
                name: "AnalysisJobs");

            migrationBuilder.DropTable(
                name: "CaptureArtifacts");
        }
    }
}
