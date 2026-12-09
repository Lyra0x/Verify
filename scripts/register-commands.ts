/**
 * Register the bot's slash commands with Discord.
 *
 * Usage:
 *   DISCORD_APPLICATION_ID=... DISCORD_BOT_TOKEN=... [DISCORD_GUILD_ID=...] \
 *     npm run register-commands
 *
 * Supplying DISCORD_GUILD_ID registers guild-scoped commands (instant);
 * omitting it registers global commands (may take up to an hour to propagate).
 */

import { DISCORD_COMMANDS, registerCommands } from '../src/services/discord/rest';

async function main(): Promise<void> {
  const appId = process.env.DISCORD_APPLICATION_ID;
  const botToken = process.env.DISCORD_BOT_TOKEN;
  const guildId = process.env.DISCORD_GUILD_ID;

  if (!appId || !botToken) {
    console.error(
      'Missing DISCORD_APPLICATION_ID or DISCORD_BOT_TOKEN environment variables.',
    );
    process.exitCode = 1;
    return;
  }

  const scope = guildId ? `guild ${guildId}` : 'globally';
  console.log(`Registering ${DISCORD_COMMANDS.length} command(s) ${scope}...`);

  const result = await registerCommands(appId, botToken, DISCORD_COMMANDS, guildId);
  console.log('Registered commands:', result);
}

main().catch((err: unknown) => {
  console.error('Failed to register commands:', err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
