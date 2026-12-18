# MariaDB and localhost setup

Use the same MariaDB database that the uploaded bot already uses. `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`, and `MYSQL_SSL` keep their names because the `mysql2` driver speaks MariaDB's wire protocol. Use MariaDB 11.4 LTS for the reference deployment; see `VALIDATION.md` for tested versions. A particular older XAMPP/MariaDB installation still needs its own compatibility check.

## Existing database: upgrade without resetting the gate

1. Stop the old bot. Export a database backup in phpMyAdmin and save the private `.env` separately. Never include `.env` in a shared ZIP.
2. Extract this release into a new folder and copy your `.env` there. Retain the existing database name, gate roles, verification channel, OAuth settings, and credentials.
3. Preferred path: temporarily use a migration account with `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, and `INDEX` on the target database, then run:

   ```powershell
   npm ci
   npm run migrate
   npm run check
   npm test
   npm run security:check
   npm start
   ```

4. phpMyAdmin alternative: select the existing target database, then import **`phase4-upgrade.sql`**. This file includes the earlier additive upgrades and upgrades the selected database rather than forcing a database name. Do not import the fresh-install file into an existing installation. After manual import, run `npm run migrate` with migration permissions once before starting the bot to establish checksum history; the shipped schema operations are idempotent.
5. Return to a dedicated runtime account with ordinary data permissions only. Do not re-run `/security init` for a guild already configured.

Migrations `001`/`002` preserve/add the original join-gate and Phase 2 tables/columns. `003` adds defense state, evidence, incidents, and role actions; `004` adds membership binding; `005` adds observe mode and the safer raid lifecycle. `006` adds managed native AutoMod state, `007` preserves category routes and managed private log channels, `008` adds encrypted recovery storage/journals/mappings, `009` adds quarantine settings and durable member cases, and `010` adds the durable attacking-account ban journal. Keep and apply all ten supplied migrations in order. The runner takes a schema lock and records checksums. Do not edit a migration after it has been applied. MariaDB DDL is not an all-or-nothing transaction; inspect a failed migration before retrying and keep the backup.

Old unbound challenges cannot grant roles after this upgrade. Members waiting on one must request a new `/verify`; already verified members keep their roles. Do not restart an old binary against the upgraded database, because it does not honor the new hold and membership rules.

## New localhost installation on Windows / XAMPP

1. Start MariaDB. XAMPP may label the service **MySQL**.
2. Create a database such as `sentinel` with `utf8mb4_unicode_ci`, then select that database in phpMyAdmin and import **`discord-sentinel-mariadb.sql`** with an administrator account. The import does not force a database name. Alternatively, set the desired name in `.env` and use `npm run migrate` with a migration account against the empty database. After manual import, run the migration runner once with DDL permissions to record checksum history.
3. Create a dedicated application user. Replace the password, and use only the host entries your local installation needs:

   ```sql
   CREATE USER IF NOT EXISTS 'sentinel'@'localhost' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
   CREATE USER IF NOT EXISTS 'sentinel'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
   GRANT SELECT, INSERT, UPDATE, DELETE ON sentinel.* TO 'sentinel'@'localhost';
   GRANT SELECT, INSERT, UPDATE, DELETE ON sentinel.* TO 'sentinel'@'127.0.0.1';
   ```

   `CREATE USER IF NOT EXISTS` does not reset an existing user's password. If the account already exists, intentionally set its password and keep `.env` synchronized. Grant DDL permissions only to the account used to run migrations.

4. In PowerShell in the extracted project directory:

   ```powershell
   Copy-Item .env.localhost.example .env
   npm ci
   ```

5. Set your Discord bot token, Application ID, OAuth2 Client Secret, and database password in the private `.env`. Keep the local values consistent:

   ```dotenv
   NODE_ENV=development
   PUBLIC_BASE_URL=http://localhost:3000
   WEB_HOST=127.0.0.1
   WEB_PORT=3000
   MYSQL_HOST=127.0.0.1
   MYSQL_PORT=3306
   MYSQL_USER=sentinel
   MYSQL_PASSWORD=CHANGE_ME_STRONG_PASSWORD
   MYSQL_DATABASE=sentinel
   MYSQL_SSL=false
   TOKEN_LEAK_GUARD=false
   ```

6. In Discord Developer Portal, register the exact OAuth2 redirect `http://localhost:3000/auth/discord/callback` and enable Server Members Intent. Use a separate test application/server where possible. The provided Turnstile keys are official always-pass test keys and offer no real bot protection.
7. Start the bot (guild commands register automatically):

   ```powershell
   npm run check
   npm test
   npm run security:check
   npm start
   ```

8. Check `http://localhost:3000/healthz`. As the guild owner, run `/security init` for a new guild, then `/security protect confirm:true` after reviewing the created roles/channel. Set both alert channels and inspect `/security raid-status` and `/defense status`. Automatic handling starts in observe mode. Configure `/automod setup profile:balanced mode:observe confirm:true` for Discord-native filtering alerts, then review `/automod status`. Native AutoMod management also needs Manage Server.

Use `localhost` consistently in the browser, `PUBLIC_BASE_URL`, and OAuth redirect. `127.0.0.1` is a different cookie host. A localhost link works only on the computer opening it; remote community members need a reachable HTTPS hostname and real hostname-restricted Turnstile keys. Do not expose local always-pass test keys through a public tunnel. The production Compose configuration requires real keys and HTTPS.

## Troubleshooting

| Symptom | Check |
|---|---|
| Unknown collation `utf8mb4_0900_ai_ci` | Use the MariaDB schema, not the earlier MySQL-only schema |
| Access denied | Database username/password and matching MariaDB host grant; runtime/migration account privileges |
| Connection refused | MariaDB service and configured port in XAMPP `my.ini` |
| Unknown database or missing table | Correct `MYSQL_DATABASE` selected; all migrations/import steps completed |
| Changed migration checksum | Restore the original applied file; add a new migration for a new schema change |
| Port 3000 in use | Change `WEB_PORT`, `PUBLIC_BASE_URL`, and Discord's registered OAuth callback together |
| Wrong bot application | `DISCORD_TOKEN` must belong to `DISCORD_APPLICATION_ID` |
| Challenge always passes | Local Turnstile test keys are intended to pass; production needs real keys |
| Challenge passed but role not granted | Check both raid state and defense hold, role hierarchy, safe gate roles, and membership binding |
| Ending lockdown did not reopen invites | The command ends the local hold; let Discord's pause expire or review it in Discord safety controls |

The code does not need your Discord account password or a user token. Store only the official bot token and OAuth client secret in the deployment environment.
