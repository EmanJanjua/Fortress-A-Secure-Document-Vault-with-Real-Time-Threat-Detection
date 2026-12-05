using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Database;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class HealthController : ControllerBase
{
    private readonly DatabaseConnection _db;

    public HealthController(DatabaseConnection db) => _db = db;

    [HttpGet]
    public IActionResult GetHealth()
    {
        using var conn = _db.CreateAndOpenConnection();
        using var cmd = new SqlCommand("SELECT 1;", conn);
        int ping = Convert.ToInt32(cmd.ExecuteScalar());
        return Ok(new
        {
            status = ping == 1 ? "Healthy" : "Degraded",
            service = "Fortress.Api",
            database = "FortressDB",
            utcTimestamp = DateTime.UtcNow
        });
    }
}
