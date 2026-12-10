export interface Env {
  DB: D1Database;
  CACHE: KVNamespace;

  APP_BASE_URL: string;
  TURNSTILE_MODE?: 'invisible' | 'managed';
  VPNGATE_ENABLED?: string;
  VPNGATE_CSV_URL?: string;
  IPAPI_BASE_URL?: string;
  IPINFO_BASE_URL?: string;

  DISCORD_PUBLIC_KEY: string;
  DISCORD_BOT_TOKEN: string;
  DISCORD_APPLICATION_ID: string;
  DISCORD_CLIENT_ID: string;
  DISCORD_CLIENT_SECRET: string;

  TURNSTILE_SITE_KEY: string;
  TURNSTILE_SECRET_KEY: string;

  HMAC_SECRET: string;

  BOT_OWNER_IDS?: string;
  ADMIN_GUILD_ID?: string;
  ALLOW_DEV_IP_FALLBACK?: string;
}
