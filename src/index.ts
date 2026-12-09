/**
 * Cloudflare Worker entrypoint.
 *
 * `createApp()` accepts an injectable fetch implementation so the whole HTTP
 * surface (OAuth, page rendering, submission, interactions) can be exercised
 * in Vitest without touching the network.
 */

import { Hono } from 'hono';
import type { Env } from './types/env';
import { handleDiscordInteraction } from './services/discord/interactions';
import { setDefaultFetcher } from './utils/fetcher';
import { authRoutes } from './routes/auth';
import { verifyRoutes } from './routes/verify';

export function createApp(fetcher: typeof fetch = fetch): Hono<{ Bindings: Env }> {
  setDefaultFetcher(fetcher);

  const app = new Hono<{ Bindings: Env }>();

  app.get('/', (c) =>
    c.text('Verify bot is running. Discord interactions: POST /interactions'),
  );

  app.get('/health', (c) =>
    c.json({
      ok: true,
      service: 'verify',
      timestamp: new Date().toISOString(),
    }),
  );

  app.post('/interactions', handleDiscordInteraction);

  app.route('/', authRoutes);
  app.route('/', verifyRoutes);

  app.notFound((c) => c.json({ error: 'not_found' }, 404));

  return app;
}

const app = createApp();

export default {
  fetch: app.fetch,
};
