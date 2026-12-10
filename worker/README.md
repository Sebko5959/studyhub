# Supplierplan-Worker

Sicherung des Cloudflare-Workers `supplierplan` (Stand 10.12.2026, direkt von Cloudflare gelesen).

- `worker.js`: Code des Workers. Der Block zwischen `PARSER-START` und `PARSER-END` muss gleich sein wie in `../index.html`.
- `wrangler.toml`: Einstellungen (KV-Speicher `SYNC` = schulhub-sync, Zeitplan alle 15 Minuten). Geheime Schlüssel liegen nur auf Cloudflare.

Ändern: Code im Cloudflare-Dashboard unter Workers & Pages, supplierplan, Edit code ersetzen und Deploy drücken.
