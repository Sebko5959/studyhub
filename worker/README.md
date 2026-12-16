# Supplierplan-Worker

Code des Cloudflare-Workers `supplierplan` (Stand 16.12.2026, so auf Cloudflare deployt). Routen: / (Supplierplan), /page, /cal, /sync, /push/*, /stops, /dep, /places und /trip (Linz Linien). Der Zeitplan prüft Supplierplan und Fristen.

- `worker.js`: Code des Workers. Der Block zwischen `PARSER-START` und `PARSER-END` muss gleich sein wie in `../index.html`.
- `wrangler.toml`: Einstellungen (KV-Speicher `SYNC` = schulhub-sync, Zeitplan alle 15 Minuten). Geheime Schlüssel liegen nur auf Cloudflare.

Ändern: Code im Cloudflare-Dashboard unter Workers & Pages, supplierplan, Edit code ersetzen und Deploy drücken.
