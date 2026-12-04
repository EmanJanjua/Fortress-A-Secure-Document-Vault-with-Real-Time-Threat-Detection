using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Data.Connection;
using Microsoft.Data.SqlClient;

namespace Fortress.Data.Repositories;

/// <summary>
/// ADO.NET repository reading RBAC Roles, Permissions, and RolePermissions matrix.
/// </summary>
public class RoleRepository : BaseRepository, IRoleRepository
{
    public RoleRepository(DatabaseConnection db) : base(db) { }

    public IReadOnlyList<RoleInfo> GetAllRoles()
    {
        const string sql = "SELECT RoleId, RoleName, Description FROM dbo.Roles ORDER BY RoleId ASC;";
        return ExecuteReader(sql, rdr => new RoleInfo
        {
            RoleId = rdr.GetInt32(rdr.GetOrdinal("RoleId")),
            RoleName = rdr.GetString(rdr.GetOrdinal("RoleName")),
            Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? null : rdr.GetString(rdr.GetOrdinal("Description"))
        });
    }

    public IReadOnlyList<PermissionInfo> GetAllPermissions()
    {
        const string sql = "SELECT PermissionId, Code, Description FROM dbo.Permissions ORDER BY PermissionId ASC;";
        return ExecuteReader(sql, rdr => new PermissionInfo
        {
            PermissionId = rdr.GetInt32(rdr.GetOrdinal("PermissionId")),
            Code = rdr.GetString(rdr.GetOrdinal("Code")),
            Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? null : rdr.GetString(rdr.GetOrdinal("Description"))
        });
    }

    public Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap()
    {
        const string sql = @"
            SELECT RP.RoleId, P.Code
            FROM dbo.RolePermissions RP
            INNER JOIN dbo.Permissions P ON RP.PermissionId = P.PermissionId
            ORDER BY RP.RoleId ASC, P.PermissionId ASC;";

        var rows = ExecuteReader(sql, rdr => (
            RoleId: rdr.GetInt32(rdr.GetOrdinal("RoleId")),
            Code: rdr.GetString(rdr.GetOrdinal("Code"))
        ));

        return rows
            .GroupBy(x => x.RoleId)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<string>)g.Select(x => x.Code).ToList());
    }
}
