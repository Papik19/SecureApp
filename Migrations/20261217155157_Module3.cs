using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SecureApp.Migrations
{
    /// <inheritdoc />
    public partial class Module3 : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Hash",
                table: "SecurityEvents",
                type: "TEXT",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Result",
                table: "SecurityEvents",
                type: "TEXT",
                maxLength: 10,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "Target",
                table: "SecurityEvents",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "SecurityAlerts",
                columns: table => new
                {
                    Id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Rule = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                    RuleKey = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                    Message = table.Column<string>(type: "TEXT", maxLength: 500, nullable: false),
                    IsRead = table.Column<bool>(type: "INTEGER", nullable: false),
                    ReadBy = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                    ReadAt = table.Column<DateTime>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityAlerts", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_SecurityEvents_Login",
                table: "SecurityEvents",
                column: "Login");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityAlerts_IsRead",
                table: "SecurityAlerts",
                column: "IsRead");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityAlerts_RuleKey",
                table: "SecurityAlerts",
                column: "RuleKey");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "SecurityAlerts");

            migrationBuilder.DropIndex(
                name: "IX_SecurityEvents_Login",
                table: "SecurityEvents");

            migrationBuilder.DropColumn(
                name: "Hash",
                table: "SecurityEvents");

            migrationBuilder.DropColumn(
                name: "Result",
                table: "SecurityEvents");

            migrationBuilder.DropColumn(
                name: "Target",
                table: "SecurityEvents");
        }
    }
}
