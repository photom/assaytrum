// The DNS-over-HTTPS servers that the page offers. Its Content-Security-Policy allows no other
// server (DEM-002, DEM-015).

import type { DnsSource } from './form.ts';

export interface Provider {
  name: string;
  url: string;
}

export const PROVIDERS = {
  cloudflare: { name: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query' },
  google: { name: 'Google', url: 'https://dns.google/dns-query' },
} satisfies { [source: string]: Provider };

/** The provider of a DNS source, if it has one. */
export function providerOf(source: DnsSource): Provider | undefined {
  return source === 'cloudflare' || source === 'google' ? PROVIDERS[source] : undefined;
}
