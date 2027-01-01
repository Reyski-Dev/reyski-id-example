export function verifyWebhookSignature(
  secret: string,
  header: string,
  rawBody: string,
  nowSec?: number,
  toleranceSec?: number,
): boolean;

export function verifyJwt(
  token: string,
  jwks: { keys: Array<Record<string, unknown>> },
  opts?: {
    issuer?: string;
    audience?: string;
    nonce?: string;
    now?: number;
    requireBackchannelEvent?: boolean;
  },
): Record<string, unknown>;

export function createMinimalApp(
  env?: Record<string, string | undefined>,
  deps?: { fetchImpl?: typeof fetch; now?: () => number },
): {
  server: import("node:http").Server;
  config: Record<string, string>;
  states: Map<string, unknown>;
  sessions: Map<string, unknown>;
};
