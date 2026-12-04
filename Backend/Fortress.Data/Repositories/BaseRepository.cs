using Fortress.Data.Connection;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

/// <summary>
/// Base repository implementing reusable, parameterized ADO.NET query execution.
/// Guarantees SQL injection prevention and consistent resource disposal.
/// </summary>
public abstract class BaseRepository
{
    protected readonly DatabaseConnection Db;

    protected BaseRepository(DatabaseConnection db)
    {
        Db = db ?? throw new ArgumentNullException(nameof(db));
    }

    protected int ExecuteNonQuery(string sql, SqlParameter[]? parameters = null, CommandType commandType = CommandType.Text, SqlTransaction? transaction = null)
    {
        if (transaction != null)
        {
            using var cmd = CreateCommand(sql, parameters, commandType, transaction.Connection, transaction);
            return cmd.ExecuteNonQuery();
        }

        using var conn = Db.CreateAndOpenConnection();
        using var command = CreateCommand(sql, parameters, commandType, conn, null);
        return command.ExecuteNonQuery();
    }

    protected T? ExecuteScalar<T>(string sql, SqlParameter[]? parameters = null, CommandType commandType = CommandType.Text, SqlTransaction? transaction = null)
    {
        if (transaction != null)
        {
            using var cmd = CreateCommand(sql, parameters, commandType, transaction.Connection, transaction);
            object? result = cmd.ExecuteScalar();
            return result == null || result == DBNull.Value ? default : (T)Convert.ChangeType(result, typeof(T));
        }

        using var conn = Db.CreateAndOpenConnection();
        using var command = CreateCommand(sql, parameters, commandType, conn, null);
        object? res = command.ExecuteScalar();
        return res == null || res == DBNull.Value ? default : (T)Convert.ChangeType(res, typeof(T));
    }

    protected List<T> ExecuteReader<T>(string sql, Func<SqlDataReader, T> map, SqlParameter[]? parameters = null, CommandType commandType = CommandType.Text, SqlTransaction? transaction = null)
    {
        var list = new List<T>();
        if (transaction != null)
        {
            using var cmd = CreateCommand(sql, parameters, commandType, transaction.Connection, transaction);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(map(reader));
            }
            return list;
        }

        using var conn = Db.CreateAndOpenConnection();
        using var command = CreateCommand(sql, parameters, commandType, conn, null);
        using var rdr = command.ExecuteReader();
        while (rdr.Read())
        {
            list.Add(map(rdr));
        }
        return list;
    }

    protected T? ExecuteReaderSingle<T>(string sql, Func<SqlDataReader, T> map, SqlParameter[]? parameters = null, CommandType commandType = CommandType.Text, SqlTransaction? transaction = null)
    {
        var results = ExecuteReader(sql, map, parameters, commandType, transaction);
        return results.Count > 0 ? results[0] : default;
    }

    private static SqlCommand CreateCommand(string sql, SqlParameter[]? parameters, CommandType commandType, SqlConnection conn, SqlTransaction? trans)
    {
        var cmd = new SqlCommand(sql, conn, trans)
        {
            CommandType = commandType
        };

        if (parameters != null && parameters.Length > 0)
        {
            foreach (var p in parameters)
            {
                if (p.Direction == ParameterDirection.Input && p.Value == null)
                {
                    p.Value = DBNull.Value;
                }
                cmd.Parameters.Add(p);
            }
        }

        return cmd;
    }
}
