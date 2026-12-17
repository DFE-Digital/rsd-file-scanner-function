# Security

Inbound trust is the Service Bus connection. Outbound ClamAV uses Entra client credentials / MI (`ClamAvApiClient` section). `GET /api/health` is anonymous by design and returns only status, service name and build version: keep it free of configuration, connection details and data. SAS URLs in messages are **capabilities** — do not log them. Cache-by-hash must not leak tenant identity (routing restamp on hit).
