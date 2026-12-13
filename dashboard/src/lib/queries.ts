// Every read the dashboard makes goes through TanStack Query: one cache shared
// by all pages and the shell, so the entrypoints the overview loaded render at
// once on their own page, and the shell's diagnostics badge and the
// diagnostics page poll the API once between them.

import { QueryClient, queryOptions } from '@tanstack/svelte-query';
import {
  getConfig,
  getEntrypoint,
  getMetrics,
  health,
  listCertificates,
  listDiagnostics,
  listEntrypoints,
  listProviders
} from './api';

/** How often a page on screen polls the API. Polling stops while the tab is
 *  hidden and resumes on focus. */
export const POLL_MS = 5000;

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchInterval: POLL_MS,
      // A 4xx will not fix itself on retry; a dropped connection might.
      retry: 1
    }
  }
});

export const keys = {
  entrypoints: ['entrypoints'] as const,
  entrypoint: (id: string) => ['entrypoints', id] as const,
  diagnostics: ['diagnostics'] as const,
  providers: ['providers'] as const,
  certificates: ['certificates'] as const,
  config: ['config'] as const,
  metrics: ['metrics'] as const,
  health: ['health'] as const
};

export const queries = {
  entrypoints: () => queryOptions({ queryKey: keys.entrypoints, queryFn: listEntrypoints }),
  entrypoint: (id: string) =>
    queryOptions({ queryKey: keys.entrypoint(id), queryFn: () => getEntrypoint(id) }),
  diagnostics: () => queryOptions({ queryKey: keys.diagnostics, queryFn: listDiagnostics }),
  providers: () => queryOptions({ queryKey: keys.providers, queryFn: listProviders }),
  certificates: () =>
    queryOptions({
      queryKey: keys.certificates,
      queryFn: listCertificates,
      // Expiry moves by the day: no need to follow it as closely as routes.
      refetchInterval: 10_000
    }),
  config: () => queryOptions({ queryKey: keys.config, queryFn: getConfig }),
  metrics: () => queryOptions({ queryKey: keys.metrics, queryFn: getMetrics }),
  /** The health answer with the time it took, which the Health page shows. */
  health: () =>
    queryOptions({
      queryKey: keys.health,
      queryFn: async () => {
        const started = performance.now();
        const payload = await health();
        return { payload, latencyMs: Math.round(performance.now() - started) };
      },
      // A health check reports a failure as it happens, without a second try.
      retry: false
    })
};

/** Drops every cached answer and refetches what is on screen: for a sign-in,
 *  a sign-out or another API address, after which nothing cached is valid. */
export function resetCache(): Promise<void> {
  return queryClient.resetQueries();
}

/** The message of a failed query, for the error banners. */
export function errorText(error: unknown): string | null {
  if (!error) {
    return null;
  }
  return error instanceof Error ? error.message : String(error);
}
