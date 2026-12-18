using Fortress.Api.Middleware;
using Fortress.Api.Services;
using Fortress.Core.Interfaces;
using Fortress.Data.Repositories;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Services.Audit;
using Fortress.Services.Authentication;
using Fortress.Services.Dashboards;
using Fortress.Services.Email;
using Fortress.Services.Otp;
using Fortress.Services.Sharing;
using Fortress.Services.Threat;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using System.Text.Json;

DotNetEnv.Env.TraversePath().Load();

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers()
    .AddApplicationPart(typeof(UsersController).Assembly)
    .AddJsonOptions(opts =>
    {
        opts.JsonSerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    });

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>()
    ?? new[] { "http://127.0.0.1:5505", "http://localhost:5505" };

builder.Services.AddCors(options =>
{
    options.AddPolicy("FortressFrontend", policy =>
    {
        policy.WithOrigins(allowedOrigins)
              .WithHeaders("Authorization", "Content-Type", "X-StepUp-Otp")
              .WithMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
              .AllowCredentials();
    });
});

// Database connection
string? connStr = builder.Configuration.GetConnectionString("DefaultConnection");
builder.Services.AddSingleton(_ => new DatabaseConnection(connStr));

// ADO.NET Repositories
builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddScoped<IVaultRepository, VaultRepository>();
builder.Services.AddScoped<IFileRepository, FileRepository>();
builder.Services.AddScoped<IOtpRepository, OtpRepository>();
builder.Services.AddScoped<IShareRepository, ShareRepository>();
builder.Services.AddScoped<IThreatRepository, ThreatRepository>();
builder.Services.AddScoped<IAuditRepository, AuditRepository>();
builder.Services.AddScoped<UserSessionRepository>();
builder.Services.AddScoped<IUserSessionRepository>(sp => sp.GetRequiredService<UserSessionRepository>());
builder.Services.AddScoped<IUserSessionRevoker>(sp => sp.GetRequiredService<UserSessionRepository>());
builder.Services.AddScoped<ITopSecretSessionManager>(sp => sp.GetRequiredService<UserSessionRepository>());
builder.Services.AddScoped<ISystemSettingRepository, SystemSettingRepository>();
builder.Services.AddScoped<INotificationRepository, NotificationRepository>();
builder.Services.AddScoped<IRoleRepository, RoleRepository>();
builder.Services.AddScoped<IGuestInvitationRepository, GuestInvitationRepository>();
builder.Services.AddScoped<IUserService, UserService>();

// Core Security & Business Services
builder.Services.AddSingleton(sp => EmailOptions.FromConfiguration(builder.Configuration));
builder.Services.AddSingleton<IRichEmailSender>(sp =>
{
    bool isDev = sp.GetRequiredService<IWebHostEnvironment>().IsDevelopment();
    return new SmtpEmailSender(builder.Configuration, isDev);
});
builder.Services.AddSingleton<IEmailSender>(sp => sp.GetRequiredService<IRichEmailSender>());
builder.Services.AddSingleton<OtpChallengeTokenService>();
builder.Services.AddScoped<AuditLogger>();
builder.Services.AddScoped<IAuditLogger>(sp => sp.GetRequiredService<AuditLogger>());
builder.Services.AddScoped<IAuditVerifier>(sp => sp.GetRequiredService<AuditLogger>());
builder.Services.AddScoped<IOtpService>(sp =>
{
    bool allowAnyCodeForPreview = sp.GetRequiredService<IWebHostEnvironment>().IsDevelopment()
        && builder.Configuration.GetValue<bool>("Otp:AllowAnyCodeForPreview");

    return new OtpService(
        sp.GetRequiredService<IOtpRepository>(),
        sp.GetRequiredService<IEmailSender>(),
        sp.GetService<ISystemSettingRepository>(),
        sp.GetService<INotificationRepository>(),
        sp.GetService<IAuditLogger>(),
        allowAnyCodeForPreview);
});
builder.Services.AddScoped<IThreatEngine, ThreatEngine>();
builder.Services.AddScoped<IAccessGuard, AccessGuard>();
builder.Services.AddScoped<AuthenticationService>();
builder.Services.AddScoped<DashboardService>();
builder.Services.AddScoped<IVaultService, VaultService>();
builder.Services.AddScoped<VaultService>(sp => (VaultService)sp.GetRequiredService<IVaultService>());
builder.Services.AddScoped<ShareService>();
builder.Services.AddScoped<GuestService>();
builder.Services.AddHostedService<ThreatDecayHostedService>();
builder.Services.AddScoped<IFileService>(sp =>
{
    var env = sp.GetRequiredService<IWebHostEnvironment>();
    string configured = builder.Configuration["Storage:RootPath"] ?? "";
    string rootPath = string.IsNullOrWhiteSpace(configured)
        ? Path.GetFullPath(Path.Combine(env.ContentRootPath, "..", "..", "Storage"))
        : Path.GetFullPath(configured);

    return new FileService(
        sp.GetRequiredService<IFileRepository>(),
        sp.GetRequiredService<IAccessGuard>(),
        sp.GetRequiredService<IAuditLogger>(),
        sp.GetRequiredService<IThreatEngine>(),
        rootPath,
        sp.GetRequiredService<DatabaseConnection>());
});
builder.Services.AddScoped<FileService>(sp => (FileService)sp.GetRequiredService<IFileService>());

var app = builder.Build();

app.UseCors("FortressFrontend");
app.UseMiddleware<ApiExceptionMiddleware>();
app.UseMiddleware<SessionAuthMiddleware>();
app.MapControllers();

app.Run();
