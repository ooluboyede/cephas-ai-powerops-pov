# AMI discovery: synthetic outage reference (not a release gate)

Independent exploratory branch from main. Do not merge or integrate with Gate 0.6.3.2 without design approval. No runtime patch or live telemetry authorized.

Source basis: user-supplied IBEDC MAP price list dated 9 September 2026. Lists PLC, M-Bus, RF, GSM/GPRS, cellular, DIN rail PLC and DIN rail RF configurations. DIN rail denotes mounting/form factor, not a transport. Price list does not establish protocol, event capabilities, installed population, API access, polling interval, transformer CT/PT metering, or current availability. Do not presume direct SIM access or specific vendor protocols.

Discovery requires IBEDC authorization, head-end/MDMS interfaces and sample redacted event schema; verify event IDs, last-gasp/restoration support, polling delays, clocks, source authentication, tenant/asset mapping and feeder topology. Use authorized read-only export/API, not direct access to field equipment. Customer-hosted deployment. SCADA/ADMS may corroborate but not be commanded. Predictive condition monitoring requires verified load, voltage, thermal/condition data and independent calibration, not merely outage messages.

Reference uses synthetic normalized events and assumed trusted mapping, a five-minute freshness limit and 60-second correlation window; neither threshold is approved or calibrated. No actual notifications, ingestion, topology service, cryptographic authentication, persistent deduplication, ML, full input validation or live outage confirmation. Equal-time conflicts at latest observed timestamp deny; complete order-independent historical conflict detection and bounded input remain outstanding. No production code integration.

Local Node 22.16.0: 13 tests passed, 0 failed, standalone reference only. Git blob expected 543ff212e9cb315e286dd4e99c9951a323224836; SHA-256 e8e10a3559e5a96cd218a2b987ba88306431888e3f0f1b838363295ad7606307.

Reproduce: node --test docs/prototypes/ami-outage-reference.test.cjs

No GitHub Actions requested. Existing design gate remains unaffected; further integration requires independent acceptance.
