using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Connection;

/// <summary>
/// Centralized Database Connection Provider for Fortress.
/// Requirements:
/// 1. Centralize the database connection configuration.
/// 2. Use secure connection strings (with TrustServerCertificate for local dev).
/// 3. Implement proper connection opening, pooling, and disposal.
/// 4. Zero duplicate connection strings throughout the codebase.
/// 5. Parameterized SQL queries exclusively to guarantee immunity from SQL injection.
/// </summary>
public class DatabaseConnection
{
    private readonly string _connectionString;

    public const string DefaultConnectionString =
        "Server=.\\SQLEXPRESS;Database=FortressDB;Trusted_Connection=True;TrustServerCertificate=True;MultipleActiveResultSets=True;Encrypt=False;";

    public DatabaseConnection(string? connectionString = null)
    {
        _connectionString = string.IsNullOrWhiteSpace(connectionString)
            ? DefaultConnectionString
            : connectionString;
    }

    /// <summary>
    /// Creates and opens a new SqlConnection. Caller must dispose with 'using'.
    /// </summary>
    public SqlConnection CreateAndOpenConnection()
    {
        var connection = new SqlConnection(_connectionString);
        connection.Open();
        return connection;
    }

    /// <summary>
    /// Creates a closed SqlConnection.
    /// </summary>
    public SqlConnection CreateConnection()
    {
        return new SqlConnection(_connectionString);
    }

    /// <summary>
    /// Executes a command within an explicit transaction.
    /// </summary>
    public void ExecuteInTransaction(Action<SqlConnection, SqlTransaction> action)
    {
        using var connection = CreateAndOpenConnection();
        using var transaction = connection.BeginTransaction(IsolationLevel.ReadCommitted);
        try
        {
            action(connection, transaction);
            transaction.Commit();
        }
        catch
        {
            transaction.Rollback();
            throw;
        }
    }

    /// <summary>
    /// Executes a function returning a result within an explicit transaction.
    /// </summary>
    public T ExecuteInTransaction<T>(Func<SqlConnection, SqlTransaction, T> func)
    {
        using var connection = CreateAndOpenConnection();
        using var transaction = connection.BeginTransaction(IsolationLevel.ReadCommitted);
        try
        {
            T result = func(connection, transaction);
            transaction.Commit();
            return result;
        }
        catch
        {
            transaction.Rollback();
            throw;
        }
    }
}
