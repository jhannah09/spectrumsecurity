# QA bugs

No reproduced product bugs remain open from the checks run in this environment.

## Test harness corrections

- The alert dispatcher now sends rich embeds, so its redaction/size test reads the embed description with a plain-content fallback. The product payload already met the intended behavior; the assertion targeted the old shape.
- The security hygiene test skips its symlink case when Windows returns `EPERM`/`EACCES` creating links. The scanner test still runs on environments that permit symlinks.

## To check in a configured environment

- Dashboard owner authorization, cross-account guild isolation, stale policy writes, and incident/hold actions with Discord OAuth plus a test MariaDB.
- Quarantine, recovery, anti-nuke audit lookup, Redis counters, and Panic Mode against a disposable test Discord guild with required intents/permissions.
- Migration sequence 001–016 against the intended MariaDB and shared bot/dashboard schema.
- Browser accessibility scan, narrow viewport, keyboard, and screen reader passes.
- Symlink traversal rejection on Windows with Developer Mode/admin link privileges, or on a POSIX runner.
