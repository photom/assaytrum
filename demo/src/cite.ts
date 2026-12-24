// Links from the sections that a step cites to their text.

export interface Cite {
  label: string;
  url: string;
}

/** `cite` is a document and a part of it, in one of the three forms of the trace format:
 * `RFC 6376 §3.4.4`, `RFC 9989 Appendix A.6` or `RFC 6376 erratum 5839`. */
export function readCite(cite: string): Cite {
  const erratum = / erratum (\d+)$/.exec(cite)?.[1];
  if (erratum !== undefined) {
    return { label: cite, url: `https://www.rfc-editor.org/errata/eid${erratum}` };
  }
  const [, document = cite, kind, part = ''] = /^(.*?) (§|Appendix )([A-Z0-9.]+)$/.exec(cite) ?? [];
  const rfc = /^RFC (\d+)$/.exec(document)?.[1];
  const base = rfc === undefined
    ? `https://datatracker.ietf.org/doc/html/${encodeURIComponent(document)}`
    : `https://www.rfc-editor.org/rfc/rfc${rfc}.html`;
  const anchor = part === '' ? '' : `#${kind === '§' ? 'section' : 'appendix'}-${part}`;
  // The label leaves the working group out of the name of a draft.
  return { label: cite.replace(/^draft-ietf-[a-z0-9]+-/, ''), url: `${base}${anchor}` };
}
