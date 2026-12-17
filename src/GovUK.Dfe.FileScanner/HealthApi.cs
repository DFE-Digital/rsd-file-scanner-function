using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace GovUK.Dfe.FileScanner;

/// <summary>
/// Liveness check for monitoring (for example the FlexForms Ledger's service tiles): <c>GET /api/health</c>.
/// Anonymous and cheap on purpose: it says the Function App is up and which build it runs, and touches no
/// dependency (Service Bus, Redis, ClamAV), so a dependency blip never makes a probe fail or restart the app.
/// </summary>
public static class HealthApi
{
    private static readonly string? Version =
        typeof(HealthApi).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0];

    [Function("Health")]
    public static IActionResult Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "health")] HttpRequest request) =>
        new OkObjectResult(Response());

    internal static HealthResponse Response() => new("ok", "file-scanner", Version);

    internal sealed record HealthResponse(string Status, string Service, string? Version);
}
