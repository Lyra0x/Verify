/**
 * Discord HTTP interactions endpoint.
 *
 * Verifies the Ed25519 signature, answers PINGs, and implements the
 * administrative slash commands plus the `verify:start` button.
 */

import type { Context } from 'hono';
import type {
  FingerprintRecordRow,
  GuildConfigRow,
  UserRow,
} from '../../types/domain';
import type { Env } from '../../types/env';
import { getSnowflakeCreatedAt, verifyDiscordSignature } from '../../utils/crypto';
import {
  assignVerifiedRole,
  sendChannelMessage,
  sendModLogEmbed,
  type DiscordEmbed,
} from './rest';
import { ensureCluster, getClusterMembers, unbanCluster } from '../verify/cluster';

const DISCORD_API_BASE = 'https://discord.com/api/v10';

const INTERACTION_TYPE = {
  PING: 1,
  APPLICATION_COMMAND: 2,
  MESSAGE_COMPONENT: 3,
} as const;

const RESPONSE_TYPE = {
  PONG: 1,
  CHANNEL_MESSAGE_WITH_SOURCE: 4,
} as const;

const EPHEMERAL_FLAG = 64;
const EMBED_COLOR_BRAND = 0x5865f2;
const EMBED_COLOR_SUCCESS = 0x57f287;
const EMBED_COLOR_DANGER = 0xed4245;

const MAX_FIELD_LENGTH = 1000;
const CHUNK_SIZE = 50;

const GLOBAL_COMMAND_DENIED_MESSAGE =
  'You are not authorized to use this command. Only a bot owner or an administrator in the configured admin server may use it.';

interface DiscordInteractionUser {
  id: string;
  username: string;
  global_name?: string | null;
  avatar?: string | null;
}

interface DiscordInteractionMember {
  user: DiscordInteractionUser;
  permissions?: string;
}

interface DiscordInteractionOption {
  name: string;
  type: number;
  value?: string | number | boolean;
  options?: DiscordInteractionOption[];
}

interface DiscordInteractionData {
  id?: string;
  name?: string;
  custom_id?: string;
  component_type?: number;
  options?: DiscordInteractionOption[];
}

interface DiscordInteraction {
  id: string;
  application_id: string;
  type: number;
  data?: DiscordInteractionData;
  guild_id?: string;
  channel_id?: string;
  member?: DiscordInteractionMember;
  user?: DiscordInteractionUser;
  token?: string;
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function messageResponse(
  content: string,
  embeds?: DiscordEmbed[],
  components?: unknown[],
): Response {
  return jsonResponse({
    type: RESPONSE_TYPE.CHANNEL_MESSAGE_WITH_SOURCE,
    data: {
      content,
      ...(embeds && embeds.length > 0 ? { embeds } : {}),
      ...(components && components.length > 0 ? { components } : {}),
      flags: EPHEMERAL_FLAG,
    },
  });
}

function ephemeralReply(content: string, embeds?: DiscordEmbed[]): Response {
  return messageResponse(content, embeds);
}

function verifyLinkComponents(url: string): unknown[] {
  return [
    {
      type: 1,
      components: [
        { type: 2, style: 5, label: 'Verify', url },
      ],
    },
  ];
}

function truncate(value: string, max = MAX_FIELD_LENGTH): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}

function getOption(
  options: DiscordInteractionOption[] | undefined,
  name: string,
): DiscordInteractionOption | undefined {
  return options?.find((option) => option.name === name);
}

function getStringOption(
  options: DiscordInteractionOption[] | undefined,
  name: string,
): string | undefined {
  const value = getOption(options, name)?.value;
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function getBooleanOption(
  options: DiscordInteractionOption[] | undefined,
  name: string,
): boolean | undefined {
  const value = getOption(options, name)?.value;
  return typeof value === 'boolean' ? value : undefined;
}

function getSubcommand(
  options: DiscordInteractionOption[] | undefined,
): DiscordInteractionOption | undefined {
  return options?.find((option) => option.type === 1 || option.type === 2);
}

/** True when `userId` is listed in the comma-separated `BOT_OWNER_IDS` env var. */
function isBotOwner(env: Env, userId: string): boolean {
  const raw = env.BOT_OWNER_IDS ?? '';
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .includes(userId);
}

function isAdminGuild(env: Env, guildId: string): boolean {
  return typeof env.ADMIN_GUILD_ID === 'string' && env.ADMIN_GUILD_ID.length > 0
    ? guildId === env.ADMIN_GUILD_ID
    : false;
}

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

/**
 * Discord IDs among `discordIds` that have a fingerprint or verification log
 * row scoped to `guildId`.
 */
async function getGuildScopedDiscordIds(
  db: D1Database,
  guildId: string,
  discordIds: string[],
): Promise<Set<string>> {
  const scoped = new Set<string>();
  const unique = [...new Set(discordIds.filter((id) => id.length > 0))];

  for (const chunk of chunkArray(unique, CHUNK_SIZE)) {
    const placeholders = chunk.map(() => '?').join(', ');
    for (const table of ['fingerprint_records', 'verification_logs'] as const) {
      const rows = await db
        .prepare(
          `SELECT DISTINCT discord_id FROM ${table} WHERE guild_id = ? AND discord_id IN (${placeholders})`,
        )
        .bind(guildId, ...chunk)
        .all<{ discord_id: string }>();
      for (const row of rows.results ?? []) scoped.add(row.discord_id);
    }
  }

  return scoped;
}

function hasAdministrativePermission(member: DiscordInteractionMember | undefined): boolean {
  const raw = member?.permissions;
  if (!raw) return false;
  try {
    const bits = BigInt(raw);
    // ADMINISTRATOR (0x8) or MANAGE_GUILD (0x20)
    return (bits & 0x8n) !== 0n || (bits & 0x20n) !== 0n;
  } catch {
    return false;
  }
}

function interactionUserId(interaction: DiscordInteraction): string {
  return interaction.member?.user.id ?? interaction.user?.id ?? 'unknown';
}

function baseUrl(env: Env): string {
  return env.APP_BASE_URL.replace(/\/+$/, '');
}

interface DiscordRestUser {
  id: string;
  username: string;
  global_name?: string | null;
  avatar?: string | null;
}

async function fetchDiscordUser(env: Env, userId: string): Promise<DiscordRestUser | null> {
  try {
    const res = await fetch(`${DISCORD_API_BASE}/users/${encodeURIComponent(userId)}`, {
      method: 'GET',
      headers: {
        Authorization: `Bot ${env.DISCORD_BOT_TOKEN}`,
        'User-Agent': 'DiscordBot (https://github.com/verify-bot, 1.0.0)',
      },
    });
    if (!res.ok) return null;
    return (await res.json()) as DiscordRestUser;
  } catch {
    return null;
  }
}

function parseReasons(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.map((item) => (typeof item === 'string' ? item : JSON.stringify(item)));
    }
    return [String(parsed)];
  } catch {
    return [raw];
  }
}

/* ------------------------------------------------------------------ */
/* Command handlers                                                    */
/* ------------------------------------------------------------------ */

async function handleSetupVerify(
  env: Env,
  interaction: DiscordInteraction,
  guildId: string,
): Promise<Response> {
  const options = interaction.data?.options;
  const channelId = getStringOption(options, 'channel');
  const roleId = getStringOption(options, 'role');
  const logChannelId = getStringOption(options, 'log_channel');

  if (!channelId || !roleId || !logChannelId) {
    return ephemeralReply('Missing required options: `channel`, `role`, and `log_channel`.');
  }

  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO guild_configs
       (guild_id, verified_role_id, log_channel_id, verify_channel_id, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(guild_id) DO UPDATE SET
       verified_role_id = excluded.verified_role_id,
       log_channel_id = excluded.log_channel_id,
       verify_channel_id = excluded.verify_channel_id,
       updated_at = excluded.updated_at`,
  )
    .bind(guildId, roleId, logChannelId, channelId, now, now)
    .run();

  const loginUrl = `${baseUrl(env)}/auth/login?guild_id=${encodeURIComponent(guildId)}`;
  const panelEmbed: DiscordEmbed = {
    title: 'Verification Required',
    description:
      'To keep this server safe from alt accounts and raids, every member must verify.\n\n' +
      'Click the button below, sign in with Discord, and complete the browser check.',
    color: EMBED_COLOR_BRAND,
    footer: { text: 'Verify' },
    timestamp: new Date().toISOString(),
  };

  const posted = await sendChannelMessage(env.DISCORD_BOT_TOKEN, channelId, {
    embeds: [panelEmbed],
    components: verifyLinkComponents(loginUrl),
  });

  if (!posted.ok) {
    return ephemeralReply(
      `Configuration saved, but posting the verification panel failed (${posted.status}): ${
        posted.error ?? 'unknown error'
      }`,
    );
  }

  return ephemeralReply(
    `Verification configured.\n• Panel: <#${channelId}>\n• Verified role: <@&${roleId}>\n• Log channel: <#${logChannelId}>`,
  );
}

async function handleAltCheck(
  env: Env,
  interaction: DiscordInteraction,
  guildId: string,
  privileged: boolean,
): Promise<Response> {
  const userId = getStringOption(interaction.data?.options, 'user');
  if (!userId) return ephemeralReply('Missing required option: `user`.');

  const user = await env.DB.prepare('SELECT * FROM users WHERE discord_id = ?')
    .bind(userId)
    .first<UserRow>();

  if (!user) {
    return ephemeralReply(
      privileged
        ? `No verification record found for <@${userId}>.`
        : `No verification record found for <@${userId}> in this server.`,
    );
  }

  const { root, users } = await getClusterMembers(env.DB, user.person_id);
  const clusterUsers: UserRow[] = users.length > 0 ? users : [user];

  // Guild-scoped callers may only inspect identities that were seen in this
  // guild, and must not see accounts verified solely in other guilds.
  let scopedDiscordIds: Set<string> | null = null;
  if (!privileged) {
    scopedDiscordIds = await getGuildScopedDiscordIds(
      env.DB,
      guildId,
      clusterUsers.map((member) => member.discord_id),
    );
    if (scopedDiscordIds.size === 0) {
      return ephemeralReply(`No verification record found for <@${userId}> in this server.`);
    }
  }

  const latestQuery = privileged
    ? 'SELECT * FROM fingerprint_records WHERE person_id = ? ORDER BY created_at DESC LIMIT 1'
    : 'SELECT * FROM fingerprint_records WHERE person_id = ? AND guild_id = ? ORDER BY created_at DESC LIMIT 1';
  let latest = await env.DB.prepare(latestQuery)
    .bind(...(privileged ? [user.person_id] : [user.person_id, guildId]))
    .first<FingerprintRecordRow>();

  if (!latest) {
    const latestByDiscordQuery = privileged
      ? 'SELECT * FROM fingerprint_records WHERE discord_id = ? ORDER BY created_at DESC LIMIT 1'
      : 'SELECT * FROM fingerprint_records WHERE discord_id = ? AND guild_id = ? ORDER BY created_at DESC LIMIT 1';
    latest = await env.DB.prepare(latestByDiscordQuery)
      .bind(...(privileged ? [userId] : [userId, guildId]))
      .first<FingerprintRecordRow>();
  }

  const visibleUsers = scopedDiscordIds
    ? clusterUsers.filter((member) => scopedDiscordIds?.has(member.discord_id))
    : clusterUsers;

  const linkedIds =
    visibleUsers.length > 0
      ? visibleUsers
          .map((member: UserRow) => `<@${member.discord_id}> \`${member.discord_id}\` (${member.username})`)
          .join('\n')
      : `<@${user.discord_id}> \`${user.discord_id}\``;

  const banState = root?.is_banned
    ? `Banned${root.ban_reason ? `: ${root.ban_reason}` : ''}`
    : 'Not banned';

  const reasons = latest ? parseReasons(latest.reasons_json) : [];

  const embed: DiscordEmbed = {
    title: `Alt check: ${user.username}`,
    color: root?.is_banned ? EMBED_COLOR_DANGER : EMBED_COLOR_BRAND,
    fields: [
      { name: 'Discord ID', value: truncate(`\`${user.discord_id}\``), inline: true },
      { name: 'Person ID', value: truncate(`\`${user.person_id}\``), inline: true },
      { name: 'Cluster status', value: truncate(banState), inline: true },
      { name: 'Verified', value: user.is_verified ? 'Yes' : 'No', inline: true },
      {
        name: 'Manually approved',
        value: user.is_manually_approved ? 'Yes' : 'No',
        inline: true,
      },
      {
        name: 'Normalized email',
        value: privileged ? truncate(user.normalized_email ?? 'none') : 'restricted',
        inline: true,
      },
      {
        name: `Linked accounts (${visibleUsers.length})`,
        value: truncate(linkedIds),
      },
      {
        name: 'Latest risk score',
        value: latest ? `${latest.risk_score} (${latest.decision})` : 'none',
        inline: true,
      },
      {
        name: 'Latest fingerprint',
        value: latest
          ? truncate(
              `IP prefix: \`${latest.ip_prefix24}\`\nASN: ${latest.asn ?? 'unknown'}\nAt: ${new Date(
                latest.created_at,
              ).toISOString()}`,
            )
          : 'none',
      },
      {
        name: 'Latest reasons',
        value: reasons.length > 0 ? truncate(reasons.join('\n')) : 'none',
      },
    ],
    footer: { text: 'Verify · alt check' },
    timestamp: new Date().toISOString(),
  };

  return ephemeralReply('', [embed]);
}

async function handleBlacklistGuild(
  env: Env,
  interaction: DiscordInteraction,
): Promise<Response> {
  const options = interaction.data?.options;
  const subcommand = getSubcommand(options);
  if (!subcommand) return ephemeralReply('Missing subcommand.');

  const addedBy = interactionUserId(interaction);
  const now = Date.now();

  if (subcommand.name === 'add') {
    const guildId = getStringOption(subcommand.options, 'guild_id');
    const reason = getStringOption(subcommand.options, 'reason') ?? null;
    if (!guildId) return ephemeralReply('Missing required option: `guild_id`.');
    if (!/^\d{17,20}$/.test(guildId)) {
      return ephemeralReply('`guild_id` must be a numeric Discord guild ID.');
    }

    await env.DB.prepare(
      `INSERT INTO blacklisted_guilds (guild_id, reason, added_by, created_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(guild_id) DO UPDATE SET reason = excluded.reason`,
    )
      .bind(guildId, reason, addedBy, now)
      .run();

    return ephemeralReply(`Blacklisted guild \`${guildId}\`${reason ? ` — ${reason}` : ''}.`);
  }

  if (subcommand.name === 'remove') {
    const guildId = getStringOption(subcommand.options, 'guild_id');
    if (!guildId) return ephemeralReply('Missing required option: `guild_id`.');

    const result = await env.DB.prepare('DELETE FROM blacklisted_guilds WHERE guild_id = ?')
      .bind(guildId)
      .run();

    if (!result.meta.changes) {
      return ephemeralReply(`Guild \`${guildId}\` was not on the blacklist.`);
    }
    return ephemeralReply(`Removed guild \`${guildId}\` from the blacklist.`);
  }

  if (subcommand.name === 'list') {
    const rows = await env.DB.prepare(
      'SELECT guild_id, reason, added_by, created_at FROM blacklisted_guilds ORDER BY created_at DESC LIMIT 50',
    ).all<{ guild_id: string; reason: string | null; added_by: string | null; created_at: number }>();

    const entries = rows.results ?? [];
    if (entries.length === 0) {
      return ephemeralReply('No guilds are blacklisted.');
    }

    const embed: DiscordEmbed = {
      title: `Blacklisted guilds (${entries.length})`,
      color: EMBED_COLOR_DANGER,
      description: truncate(
        entries
          .map(
            (row) =>
              `\`${row.guild_id}\` — ${row.reason ?? 'no reason'} (added by ${
                row.added_by ?? 'unknown'
              })`,
          )
          .join('\n'),
        4000,
      ),
    };
    return ephemeralReply('', [embed]);
  }

  return ephemeralReply('Unknown subcommand.');
}

async function handleWhitelistDomain(
  env: Env,
  interaction: DiscordInteraction,
): Promise<Response> {
  const options = interaction.data?.options;
  const subcommand = getSubcommand(options);
  if (!subcommand) return ephemeralReply('Missing subcommand.');

  const addedBy = interactionUserId(interaction);
  const now = Date.now();
  const normalizeDomain = (value: string): string => value.trim().toLowerCase();

  if (subcommand.name === 'add') {
    const rawDomain = getStringOption(subcommand.options, 'domain');
    if (!rawDomain) return ephemeralReply('Missing required option: `domain`.');

    const domain = normalizeDomain(rawDomain);
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(domain)) {
      return ephemeralReply('`domain` must be a bare domain like `example.com`.');
    }

    await env.DB.prepare(
      `INSERT INTO whitelisted_email_domains (domain, added_by, created_at)
       VALUES (?, ?, ?)
       ON CONFLICT(domain) DO NOTHING`,
    )
      .bind(domain, addedBy, now)
      .run();

    return ephemeralReply(`Whitelisted email domain \`${domain}\`.`);
  }

  if (subcommand.name === 'remove') {
    const rawDomain = getStringOption(subcommand.options, 'domain');
    if (!rawDomain) return ephemeralReply('Missing required option: `domain`.');

    const domain = normalizeDomain(rawDomain);
    const result = await env.DB.prepare('DELETE FROM whitelisted_email_domains WHERE domain = ?')
      .bind(domain)
      .run();

    if (!result.meta.changes) {
      return ephemeralReply(`\`${domain}\` was not on the whitelist.`);
    }
    return ephemeralReply(`Removed email domain \`${domain}\` from the whitelist.`);
  }

  if (subcommand.name === 'list') {
    const rows = await env.DB.prepare(
      'SELECT domain, added_by, created_at FROM whitelisted_email_domains ORDER BY domain ASC',
    ).all<{ domain: string; added_by: string | null; created_at: number }>();

    const entries = rows.results ?? [];
    if (entries.length === 0) {
      return ephemeralReply('No email domains are whitelisted.');
    }

    const embed: DiscordEmbed = {
      title: `Whitelisted email domains (${entries.length})`,
      color: EMBED_COLOR_SUCCESS,
      description: truncate(
        entries.map((row) => `\`${row.domain}\``).join('\n'),
        4000,
      ),
    };
    return ephemeralReply('', [embed]);
  }

  return ephemeralReply('Unknown subcommand.');
}

async function handleManualApprove(
  env: Env,
  interaction: DiscordInteraction,
  guildId: string,
): Promise<Response> {
  const options = interaction.data?.options;
  const userId = getStringOption(options, 'user');
  const unban = getBooleanOption(options, 'unban') === true;
  const note = getStringOption(options, 'note') ?? null;

  if (!userId) return ephemeralReply('Missing required option: `user`.');

  const existing = await env.DB.prepare('SELECT * FROM users WHERE discord_id = ?')
    .bind(userId)
    .first<UserRow>();

  const personId = existing?.person_id ?? (await ensureCluster(env.DB, userId)).person_id;

  const profile = await fetchDiscordUser(env, userId);
  const username = profile?.username ?? existing?.username ?? `user_${userId}`;
  const hasDefaultAvatar = profile ? (profile.avatar ? 0 : 1) : (existing?.has_default_avatar ?? 1);
  const now = Date.now();

  await env.DB.prepare(
    `INSERT INTO users
       (discord_id, person_id, username, email, normalized_email, email_verified,
        is_verified, is_manually_approved, account_created_at, has_default_avatar,
        connections_count, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?)
     ON CONFLICT(discord_id) DO UPDATE SET
       person_id = excluded.person_id,
       username = excluded.username,
       has_default_avatar = excluded.has_default_avatar,
       is_verified = 1,
       is_manually_approved = 1,
       updated_at = excluded.updated_at`,
  )
    .bind(
      userId,
      personId,
      username,
      existing?.email ?? null,
      existing?.normalized_email ?? null,
      existing?.email_verified ?? 0,
      existing?.account_created_at ?? getSnowflakeCreatedAt(userId),
      hasDefaultAvatar,
      existing?.connections_count ?? 0,
      now,
      now,
    )
    .run();

  if (unban) {
    await unbanCluster(env.DB, personId, now);
  }

  const config = await env.DB.prepare('SELECT * FROM guild_configs WHERE guild_id = ?')
    .bind(guildId)
    .first<GuildConfigRow>();

  const roleResult = config
    ? await assignVerifiedRole(env.DISCORD_BOT_TOKEN, guildId, userId, config.verified_role_id)
    : null;

  const details = {
    moderator_id: interactionUserId(interaction),
    note,
    unban,
    role_assignment: roleResult,
  };

  await env.DB.prepare(
    `INSERT INTO verification_logs
       (discord_id, guild_id, person_id, phase, decision, risk_score, ip, details_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      userId,
      guildId,
      personId,
      'manual_approve',
      'approved',
      0,
      'manual',
      JSON.stringify(details),
      now,
    )
    .run();

  if (config) {
    const logEmbed: DiscordEmbed = {
      title: 'Manual approval',
      color: EMBED_COLOR_SUCCESS,
      fields: [
        { name: 'User', value: `<@${userId}> \`${userId}\``, inline: true },
        { name: 'Person ID', value: `\`${personId}\``, inline: true },
        { name: 'Moderator', value: `<@${interactionUserId(interaction)}>`, inline: true },
        { name: 'Cluster unbanned', value: unban ? 'Yes' : 'No', inline: true },
        {
          name: 'Role assignment',
          value: roleResult
            ? roleResult.ok
              ? 'Assigned'
              : `Failed (${roleResult.status}): ${truncate(roleResult.error ?? 'unknown error', 300)}`
            : 'Skipped (no guild config)',
          inline: true,
        },
        { name: 'Note', value: truncate(note ?? 'none') },
      ],
      footer: { text: 'Verify · manual approval' },
      timestamp: new Date(now).toISOString(),
    };

    await sendModLogEmbed(env.DISCORD_BOT_TOKEN, config.log_channel_id, logEmbed);
  }

  const roleNote = roleResult
    ? roleResult.ok
      ? ' The verified role was assigned.'
      : ` Assigning the verified role failed (${roleResult.status}).`
    : ' No guild configuration found, so no role was assigned.';

  return ephemeralReply(
    `Manually approved <@${userId}> (\`${personId}\`).${unban ? ' Cluster ban lifted.' : ''}${roleNote}`,
  );
}

async function handleApplicationCommand(
  env: Env,
  interaction: DiscordInteraction,
): Promise<Response> {
  const name = interaction.data?.name;
  if (!name) return ephemeralReply('Malformed command.');

  const guildId = interaction.guild_id;
  if (!guildId) {
    return ephemeralReply('This command can only be used inside a server.');
  }

  const userId = interactionUserId(interaction);
  const botOwner = isBotOwner(env, userId);
  const adminGuild = isAdminGuild(env, guildId);
  const elevated =
    botOwner || (adminGuild && hasAdministrativePermission(interaction.member));
  const isGlobalCommand = name === 'blacklist-guild' || name === 'whitelist-domain';

  if (isGlobalCommand) {
    // Global commands: bot owners, or administrators of the configured admin guild.
    const authorized =
      botOwner || (adminGuild && hasAdministrativePermission(interaction.member));
    if (!authorized) {
      return ephemeralReply(GLOBAL_COMMAND_DENIED_MESSAGE);
    }
  } else if (
    !(name === 'alt-check' && elevated) &&
    !hasAdministrativePermission(interaction.member)
  ) {
    return ephemeralReply(
      'You need the **Administrator** or **Manage Server** permission to use this command.',
    );
  }

  switch (name) {
    case 'setup-verify':
      return handleSetupVerify(env, interaction, guildId);
    case 'alt-check':
      return handleAltCheck(env, interaction, guildId, elevated);
    case 'blacklist-guild':
      return handleBlacklistGuild(env, interaction);
    case 'whitelist-domain':
      return handleWhitelistDomain(env, interaction);
    case 'manual-approve':
      return handleManualApprove(env, interaction, guildId);
    default:
      return ephemeralReply(`Unknown command: \`${name}\`.`);
  }
}

async function handleMessageComponent(
  env: Env,
  interaction: DiscordInteraction,
): Promise<Response> {
  const customId = interaction.data?.custom_id;

  if (customId === 'verify:start') {
    const guildId = interaction.guild_id;
    if (!guildId) {
      return ephemeralReply('This button only works inside a server.');
    }

    const loginUrl = `${baseUrl(env)}/auth/login?guild_id=${encodeURIComponent(guildId)}`;
    return messageResponse(
      'Click the button below to continue verification.',
      undefined,
      verifyLinkComponents(loginUrl),
    );
  }

  return ephemeralReply('This interaction is no longer supported.');
}

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */

const MAX_TIMESTAMP_DRIFT_SECONDS = 300;

function isFreshTimestamp(timestamp: string, nowSeconds = Math.floor(Date.now() / 1000)): boolean {
  if (!/^\d+$/.test(timestamp)) return false;
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed)) return false;
  return Math.abs(nowSeconds - parsed) <= MAX_TIMESTAMP_DRIFT_SECONDS;
}

export async function handleDiscordInteraction(
  c: Context<{ Bindings: Env }>,
): Promise<Response> {
  const signature = c.req.header('X-Signature-Ed25519') ?? '';
  const timestamp = c.req.header('X-Signature-Timestamp') ?? '';
  const rawBody = await c.req.text();

  if (!isFreshTimestamp(timestamp)) {
    return jsonResponse({ error: 'stale or invalid request timestamp' }, 401);
  }

  const valid = await verifyDiscordSignature(
    c.env.DISCORD_PUBLIC_KEY,
    signature,
    timestamp,
    rawBody,
  );

  if (!valid) {
    return jsonResponse({ error: 'invalid request signature' }, 401);
  }

  let interaction: DiscordInteraction;
  try {
    interaction = JSON.parse(rawBody) as DiscordInteraction;
  } catch {
    return jsonResponse({ error: 'invalid json body' }, 400);
  }

  try {
    if (interaction.type === INTERACTION_TYPE.PING) {
      return jsonResponse({ type: RESPONSE_TYPE.PONG });
    }

    if (interaction.type === INTERACTION_TYPE.APPLICATION_COMMAND) {
      return await handleApplicationCommand(c.env, interaction);
    }

    if (interaction.type === INTERACTION_TYPE.MESSAGE_COMPONENT) {
      return await handleMessageComponent(c.env, interaction);
    }

    return jsonResponse({ error: 'unsupported interaction type' }, 400);
  } catch (err) {
    console.error('Discord interaction handler failed', err);
    return ephemeralReply('An internal error occurred while handling this interaction.');
  }
}
