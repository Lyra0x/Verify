/**
 * Process-wide default `fetch` used by the HTTP routes.
 *
 * Workers handlers create the Hono app once via `createApp()`. Tests inject a
 * deterministic fetch implementation there without having to thread it through
 * every route handler.
 */

let defaultFetcher: typeof fetch | null = null;

export function setDefaultFetcher(fetcher: typeof fetch | null): void {
  defaultFetcher = fetcher;
}

export function getDefaultFetcher(): typeof fetch {
  return defaultFetcher ?? fetch;
}
