# Phase 3 security and resilience upgrade — 3.1.0

This release combines the uploaded Phase 2 and Phase 3 functionality with the reviewed defensive core. MariaDB and localhost development remain supported. Existing configuration and historical Phase 3 tables are retained; the unsafe legacy anti-nuke worker is replaced, not run in parallel.

- `/defense` replaces legacy `/security nuke-*` enforcement controls. New policy starts in observe mode; legacy trust lists are historical data and do not grant permanent exemptions. Review and enable enforcement explicitly.
- Role-removal plans commit before REST, with current membership/hierarchy checks, uncertain states, and guarded owner restoration.
- Added channel-overwrite escalation and gate-overwrite removal signals. Own-bot activity is no longer blindly exempt; expected restores need a matching journal. A suspicious own-token event requires out-of-band token reset.
- Native `/automod` profiles run at Discord. Observe alerts only; enforce adds message blocking. Strict adds language presets.
- Raid detection uses distinct members and both configured signals; invite pauses have a durable planned state. Ending the local hold never clears an external Discord pause.
- Phase 3 category alert routing, private log-channel setup, and batched join notices remain available. Delivery queues and fan-out are bounded, destinations are checked freshly, and notifications do not block containment.
- Owner-only mutations, membership-bound verification, serialized OAuth-state creation, token redaction/optional leak scanning, constrained containers, and tracked MariaDB migrations are included.

Back up and stop the old process. Select the existing database, import `phase3-upgrade.sql` or run `npm run migrate`, register updated commands, then test in observe mode. Manual imports should be followed by `npm run migrate` with temporary DDL privileges to establish checksums. Old unbound verification challenges must be reissued. Historical legacy incidents are not automatically converted into trusted restoration plans. Never run old binaries against this upgraded schema.

See `ROADMAP.md` for eight gated phases and `VALIDATION.md` for actual checks. Full server snapshots, dashboard, distributed failover, and recovery of deleted message history are not delivered here.
