using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Shared.Database;

/// <summary>
/// Centralized ADO.NET SQL Server connection factory.
/// </summary>
public class DatabaseConnection
{
    private readonly string _connectionString;

    public const string DefaultConnectionString =
        "Server=.\\SQLEXPRESS;Database=FortressDB;Trusted_Connection=True;TrustServerCertificate=True;MultipleActiveResultSets=True;Encrypt=False;Connect Timeout=45;Min Pool Size=2;";

    public DatabaseConnection(string? connectionString = null)
    {
        _connectionString = string.IsNullOrWhiteSpace(connectionString)
            ? DefaultConnectionString
            : connectionString;
    }

    public SqlConnection CreateAndOpenConnection()
    {
        var connection = new SqlConnection(_connectionString);
        connection.Open();
        return connection;
    }

    public SqlConnection CreateConnection() => new SqlConnection(_connectionString);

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
