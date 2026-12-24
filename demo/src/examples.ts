// The examples of the check screen (DEM-011). A test of crates/assaytrum-wasm signs them.

import examples from './examples.json' with { type: 'json' };

export interface Example {
  id: string;
  label: string;
  message: string;
  clientIp: string;
  helo: string;
  mailFrom: string;
  rcptTo: string;
  records: string;
  /** The verification time, in seconds since 1970. */
  time: number;
}

const LABELS: { [id: string]: string } = {
  'mailing-list': 'Changed by a mailing list',
  'passes': 'Passes every check',
  'dkim2-forwarder': 'Forwarded with DKIM2',
};

export const EXAMPLES: Example[] = examples.map((example) => ({
  ...example, label: LABELS[example.id] ?? example.id,
}));
