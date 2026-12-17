# Architecture (file scanner)

`FileScanner.Run` — Service Bus trigger `%TOPIC_NAME%` / `%SUBSCRIPTION_NAME%` (`local.settings.json.template`: topic `file-scanner-requests`, subscription `file-scanner-function-app` — README may say `file-scanner-function`).

Deserialize MassTransit-style `MessageWrapper.message` → `ScanRequestedEvent`. Validate `FileUri` + `FileHash` or dead-letter.

`HealthApi.Run` — HTTP trigger `GET /api/health`, anonymous. Returns `{ status: "ok", service: "file-scanner", version }` (version from `AssemblyInformationalVersion`, build metadata cut). It touches no dependency (Service Bus, Redis, ClamAV), so it says the app is up and which build runs, not that scanning works; use it for liveness and monitoring (the FlexForms Ledger's file-scanner tile, configured in flexforms-api `Ledger:Monitoring:Services`), never as a check that calls dependencies.

`Program.cs`: `AddDfEMassTransit` publish-only, Redis `ICacheService`, `AddClamAvApiClient`.
