using Microsoft.Data.SqlClient;

namespace Fortress.Shared.Utilities;

/// <summary>
/// Shared SqlDataReader helper preventing duplicated column-check logic across ADO.NET repositories.
/// </summary>
public static class SqlReaderExtensions
{
    public static bool HasColumn(this SqlDataReader reader, string columnName)
    {
        for (int i = 0; i < reader.FieldCount; i++)
        {
            if (string.Equals(reader.GetName(i), columnName, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
