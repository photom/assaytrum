// A stand-in for a DNS-over-HTTPS server, for the tests of the lookups.

/** The type of a TXT record (RFC 1035 §3.2.2). */
const TXT = 16;

/** The name in the question of the DNS message `query`, and where the question ends. */
function questionOf(query: Uint8Array): { name: string; end: number } {
  const labels: string[] = [];
  let at = 12;
  for (let size = query[at] ?? 0; size > 0; size = query[at] ?? 0) {
    labels.push(new TextDecoder().decode(query.subarray(at + 1, at + 1 + size)));
    at += 1 + size;
  }
  return { name: labels.join('.'), end: at + 5 };
}

/** The DNS message of a lookup, from the variable `dns` of its URL (RFC 8484 §4.1). */
export function queryOf(url: string): Uint8Array {
  return Buffer.from(new URL(url).searchParams.get('dns') ?? '', 'base64url');
}

/** The name that `url` asks for. */
export function nameOf(url: string): string {
  return questionOf(queryOf(url)).name;
}

/** The response to `url` from a server that knows `records`: TXT records, one per line. */
export function replyTo(url: string, records: string): Uint8Array<ArrayBuffer> {
  const query = queryOf(url);
  const { name, end } = questionOf(query);
  const owner = `${name}. TXT "`.toLowerCase();
  const lines = records.split('\n');
  const texts = query[end - 3] !== TXT ? [] : lines
    .filter((line) => line.toLowerCase().startsWith(owner))
    .map((line) => new TextEncoder().encode(line.slice(owner.length, -1)));
  const answers = texts.flatMap((text) =>
    [0xc0, 12, 0, TXT, 0, 1, 0, 0, 0, 60, 0, text.length + 1, text.length, ...text]);
  // A name above one that exists exists (RFC 8020 §2).
  const exists = lines.some((line) => {
    const other = line.slice(0, line.indexOf('. ')).toLowerCase();
    return other === name.toLowerCase() || other.endsWith(`.${name.toLowerCase()}`);
  });
  const flags = [0x81, exists ? 0x80 : 0x83];
  const counts = [0, 1, 0, texts.length, 0, 0, 0, 0];
  return Uint8Array.from([0, 0, ...flags, ...counts, ...query.subarray(12, end), ...answers]);
}
