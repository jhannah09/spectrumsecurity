# Automatic server registration and owner diagnostics

Spectrum Security now discovers a server's ID from the Discord connection when it joins. It also checks every connected server after a restart and requeues registration when an unavailable server returns. It records the guild through the existing defense initialization; it never writes a detected guild ID into `.env` or changes another server's configuration.

Runtime slash-command registration uses the verified application ID and the actual joined guild IDs. You do not need `DISCORD_TEST_GUILD_ID` for this flow. Keep the bot token and `DISCORD_APPLICATION_ID` configured correctly. The optional `npm run register` command still supports the existing test-guild/global override and uses the same command definitions.

## Run this update

1. Stop the old bot with **Ctrl+C**. Do not leave an older copy running with the same token.
2. Extract this version into a new folder and copy your private `.env` into it. Keep the same MariaDB database and existing role/channel settings.
3. Run:

   ```sh
   npm ci
   npm run migrate
   npm start
   ```

4. Watch for `guild_commands_registered` or `guild_commands_current` in the terminal. Commands are registered directly in each joined guild. Invite the application with the `bot` and `applications.commands` scopes. If registration reports Missing Access, correct the invite/application access and restart to retry.

The sync queue compares current definitions and only overwrites commands when they differ. It processes bounded work, retries transient failures up to three attempts, and stops pending work when Spectrum Security leaves a guild or shuts down. Failure to register is logged; it does not disable the existing defense event handlers or silently grant anyone authority.

Registration does not enable enforcement, recreate roles or change containment settings. For a genuinely new configuration, the actual owner still reviews `/security init`, `/security protect confirm:true`, alert destinations and enforcement settings. Existing configurations are preserved.

## If an owner command is denied

Run `/security whoami` inside the affected server. Its private reply shows the server ID, the current owner ID fetched from Discord, your invoking user ID, and whether they match. This diagnostic does not change permissions or configuration.

All mutations use a fresh server lookup before entering the queue and another check before changes. The verified owner can proceed even if the interaction's manager permission snapshot is missing. Managers retain approved read-only status access. Role names such as “Owner,” Administrator permission, owning the bot application, and entries in an environment file do not confer server ownership.

If the IDs match but you still receive an error, share the command and private error text, without sharing `.env` or the bot token. If the IDs differ, the account invoking the command is not the owner Discord currently reports; use the actual owner account or the normal Discord ownership-transfer process. The bot has no owner-ID override.

## Automatic private server logs

Version 4.4 also discovers each joined guild for automatic log-channel setup. With Manage Channels, Spectrum Security creates a private `SPECTRUM SECURITY LOGS` category and channels for moderation, joins, bans, quarantine, unbans, detections, raid, spam, verification and anti-nuke activity. It runs on startup, new/recovered guild availability and initial setup. No hardcoded guild ID or dashboard is required.

Use `/security logs-status` to view managed channels. The owner can invoke `/security logs-setup confirm:true` to run the same idempotent setup explicitly. Initial visibility grants go to the owner and Spectrum Security; Discord Administrator holders retain access. No channel is adopted by name. Existing managed IDs and unrelated routes are preserved. Changed privacy, ownership, missing known channels or uncertain creation results require review rather than automatic recreation.

Join logs do not depend on enabling the join gate. Bans/unbans come from attributed Discord audit events; kick/timeout events reach moderation. Quarantine state changes reach their dedicated log, and detection collects raid, spam and anti-nuke notices. Delivery and queues are bounded, so logging cannot guarantee every event during outages or flooding. Logs never grant enforcement permissions or contain bot tokens/message bodies.
