/**
 * Minimal Discord REST client for the bot token API (v10).
 *
 * Every helper takes an injectable `fetcher` so the modules can be unit tested
 * without touching the network, and every helper resolves to a result object
 * (or throws only for `registerCommands`, which is a deploy-time script).
 */

const DISCORD_API_BASE = 'https://discord.com/api/v10';

export interface DiscordEmbedField {
  name: string;
  value: string;
  inline?: boolean;
}

export interface DiscordEmbed {
  title?: string;
  description?: string;
  url?: string;
  color?: number;
  fields?: DiscordEmbedField[];
  footer?: { text: string; icon_url?: string };
  author?: { name: string; icon_url?: string; url?: string };
  thumbnail?: { url: string };
  image?: { url: string };
  timestamp?: string;
}

export interface DiscordCommandOptionChoice {
  name: string;
  value: string | number;
}

export interface DiscordSlashCommandOptionDef {
  name: string;
  description: string;
  type: number;
  required?: boolean;
  choices?: DiscordCommandOptionChoice[];
  options?: DiscordSlashCommandOptionDef[];
  min_length?: number;
  max_length?: number;
  autocomplete?: boolean;
}

export interface DiscordSlashCommandDef {
  name: string;
  description: string;
  /** 1 = CHAT_INPUT (the default for slash commands) */
  type?: number;
  options?: DiscordSlashCommandOptionDef[];
  default_member_permissions?: string;
  dm_permission?: boolean;
}

/** Discord application command option types. */
export const OPTION_TYPE = {
  SUB_COMMAND: 1,
  SUB_COMMAND_GROUP: 2,
  STRING: 3,
  INTEGER: 4,
  BOOLEAN: 5,
  USER: 6,
  CHANNEL: 7,
  ROLE: 8,
  MENTIONABLE: 9,
  NUMBER: 10,
  ATTACHMENT: 11,
} as const;

/** Discord application command types. */
export const COMMAND_TYPE = {
  CHAT_INPUT: 1,
  USER: 2,
  MESSAGE: 3,
} as const;

/** Administrator (0x8) | Manage Server (0x20), matching the runtime gate. */
const MODERATOR_PERMISSION = String(0x8 | 0x20);

export const DISCORD_COMMANDS: DiscordSlashCommandDef[] = [
  {
    name: 'setup-verify',
    description: 'Configure the verification panel, verified role, and mod-log channel.',
    type: COMMAND_TYPE.CHAT_INPUT,
    default_member_permissions: MODERATOR_PERMISSION,
    dm_permission: false,
    options: [
      {
        name: 'channel',
        description: 'Channel where the verification panel will be posted.',
        type: OPTION_TYPE.CHANNEL,
        required: true,
      },
      {
        name: 'role',
        description: 'Role granted to members who pass verification.',
        type: OPTION_TYPE.ROLE,
        required: true,
      },
      {
        name: 'log_channel',
        description: 'Channel that receives moderation / verification logs.',
        type: OPTION_TYPE.CHANNEL,
        required: true,
      },
    ],
  },
  {
    name: 'alt-check',
    description: 'Inspect a user and their linked identity cluster.',
    type: COMMAND_TYPE.CHAT_INPUT,
    default_member_permissions: MODERATOR_PERMISSION,
    dm_permission: false,
    options: [
      {
        name: 'user',
        description: 'User to inspect.',
        type: OPTION_TYPE.USER,
        required: true,
      },
    ],
  },
  {
    name: 'blacklist-guild',
    description: 'Manage guilds whose members may not verify here.',
    type: COMMAND_TYPE.CHAT_INPUT,
    default_member_permissions: MODERATOR_PERMISSION,
    dm_permission: false,
    options: [
      {
        name: 'add',
        description: 'Blacklist a guild ID.',
        type: OPTION_TYPE.SUB_COMMAND,
        options: [
          {
            name: 'guild_id',
            description: 'Discord guild (server) ID.',
            type: OPTION_TYPE.STRING,
            required: true,
          },
          {
            name: 'reason',
            description: 'Why this guild is blacklisted.',
            type: OPTION_TYPE.STRING,
            required: false,
          },
        ],
      },
      {
        name: 'remove',
        description: 'Remove a guild ID from the blacklist.',
        type: OPTION_TYPE.SUB_COMMAND,
        options: [
          {
            name: 'guild_id',
            description: 'Discord guild (server) ID.',
            type: OPTION_TYPE.STRING,
            required: true,
          },
        ],
      },
      {
        name: 'list',
        description: 'List blacklisted guilds.',
        type: OPTION_TYPE.SUB_COMMAND,
      },
    ],
  },
  {
    name: 'whitelist-domain',
    description: 'Manage email domains accepted during verification.',
    type: COMMAND_TYPE.CHAT_INPUT,
    default_member_permissions: MODERATOR_PERMISSION,
    dm_permission: false,
    options: [
      {
        name: 'add',
        description: 'Allow an email domain.',
        type: OPTION_TYPE.SUB_COMMAND,
        options: [
          {
            name: 'domain',
            description: 'Domain such as example.com.',
            type: OPTION_TYPE.STRING,
            required: true,
          },
        ],
      },
      {
        name: 'remove',
        description: 'Remove an email domain from the whitelist.',
        type: OPTION_TYPE.SUB_COMMAND,
        options: [
          {
            name: 'domain',
            description: 'Domain such as example.com.',
            type: OPTION_TYPE.STRING,
            required: true,
          },
        ],
      },
      {
        name: 'list',
        description: 'List whitelisted email domains.',
        type: OPTION_TYPE.SUB_COMMAND,
      },
    ],
  },
  {
    name: 'manual-approve',
    description: 'Manually verify a user and optionally lift a cluster ban.',
    type: COMMAND_TYPE.CHAT_INPUT,
    default_member_permissions: MODERATOR_PERMISSION,
    dm_permission: false,
    options: [
      {
        name: 'user',
        description: 'User to approve.',
        type: OPTION_TYPE.USER,
        required: true,
      },
      {
        name: 'unban',
        description: 'Also lift the ban on the linked identity cluster.',
        type: OPTION_TYPE.BOOLEAN,
        required: false,
      },
      {
        name: 'note',
        description: 'Internal note stored in the moderation log.',
        type: OPTION_TYPE.STRING,
        required: false,
      },
    ],
  },
];

export interface DiscordRestResult {
  ok: boolean;
  status: number;
  error?: string;
}

interface RequestOptions {
  method: string;
  body?: unknown;
}

function authHeaders(botToken: string): Record<string, string> {
  return {
    Authorization: `Bot ${botToken}`,
    'Content-Type': 'application/json',
    'User-Agent': 'DiscordBot (https://github.com/verify-bot, 1.0.0)',
  };
}

async function errorFromResponse(res: Response, status: number): Promise<string> {
  try {
    const text = await res.text();
    if (text) return text.slice(0, 500);
  } catch {
    // fall through to the status-only message
  }
  return `HTTP ${status}`;
}

async function request(
  fetcher: typeof fetch,
  botToken: string,
  path: string,
  options: RequestOptions,
): Promise<DiscordRestResult> {
  try {
    const res = await fetcher(`${DISCORD_API_BASE}${path}`, {
      method: options.method,
      headers: authHeaders(botToken),
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });

    if (res.ok) return { ok: true, status: res.status };

    return { ok: false, status: res.status, error: await errorFromResponse(res, res.status) };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/** PUT the verified role onto a guild member. */
export async function assignVerifiedRole(
  botToken: string,
  guildId: string,
  userId: string,
  roleId: string,
  fetcher: typeof fetch = fetch,
): Promise<DiscordRestResult> {
  return request(
    fetcher,
    botToken,
    `/guilds/${encodeURIComponent(guildId)}/members/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}`,
    { method: 'PUT' },
  );
}

/** Post a single embed to a channel. */
export async function sendModLogEmbed(
  botToken: string,
  channelId: string,
  embed: DiscordEmbed,
  fetcher: typeof fetch = fetch,
): Promise<DiscordRestResult> {
  return sendChannelMessage(botToken, channelId, { embeds: [embed] }, fetcher);
}

/** Post an arbitrary message payload to a channel. */
export async function sendChannelMessage(
  botToken: string,
  channelId: string,
  payload: Record<string, unknown>,
  fetcher: typeof fetch = fetch,
): Promise<DiscordRestResult> {
  return request(
    fetcher,
    botToken,
    `/channels/${encodeURIComponent(channelId)}/messages`,
    { method: 'POST', body: payload },
  );
}

/**
 * Register (overwrite) global or guild-scoped slash commands.
 * Throws when Discord rejects the request so the deploy script fails loudly.
 */
export async function registerCommands(
  appId: string,
  botToken: string,
  commands: DiscordSlashCommandDef[],
  guildId?: string,
  fetcher: typeof fetch = fetch,
): Promise<unknown> {
  const effectiveFetcher = fetcher ?? fetch;
  const path = guildId
    ? `/applications/${encodeURIComponent(appId)}/guilds/${encodeURIComponent(guildId)}/commands`
    : `/applications/${encodeURIComponent(appId)}/commands`;

  const res = await effectiveFetcher(`${DISCORD_API_BASE}${path}`, {
    method: 'PUT',
    headers: authHeaders(botToken),
    body: JSON.stringify(commands),
  });

  const text = await res.text();
  let parsed: unknown = text;
  if (text) {
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      // keep the raw text when Discord returns something non-JSON
    }
  }

  if (!res.ok) {
    const detail =
      typeof parsed === 'string'
        ? parsed || `HTTP ${res.status}`
        : JSON.stringify(parsed);
    throw new Error(`Failed to register Discord commands (${res.status}): ${detail}`);
  }

  return parsed;
}
