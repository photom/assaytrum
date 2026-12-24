// What the screens show of a case: where a result comes from, and the button that saves one (DEM-004,
// DEM-018).

import { useState } from 'preact/hooks';
import type { CaseFile } from './cases.ts';
import type { OpenedCase } from './form.ts';
import { visible } from './message.ts';

const FILE_NAME = 'assaytrum-case.json';

/** Names the options of a case that the page doesn't know (ADR 0131). */
export function UnknownOptions({ names }: { names: string[] }) {
  return names.length === 0 ? null : (
    <p class="caution">
      This page doesn't know {names.length === 1 ? 'an option' : 'some options'} of the case:{' '}
      <code>{visible(names.join(', '))}</code>. The result can differ from the one that was saved.
    </p>
  );
}

/** Says that a result comes from a case. */
export function Replayed({ opened }: { opened: OpenedCase }) {
  return (
    <div class="replayed">
      <p>
        This is the check in <strong>{visible(opened.name)}</strong>, run again in this browser. The
        DNS answers come from the file, so nothing was sent.
      </p>
      <UnknownOptions names={opened.unknownOptions} />
    </div>
  );
}

/** Hands `bytes` to the browser as a download. */
function download(bytes: Uint8Array): void {
  const url = URL.createObjectURL(new Blob([Uint8Array.from(bytes)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = FILE_NAME;
  link.click();
  // The browser has started to read the address by then.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export function SaveCase({ save }: { save: () => CaseFile }) {
  const [said, setSaid] = useState('');
  const start = (): void => {
    const file = save();
    if ('failure' in file) {
      setSaid(`This check can't be saved. ${file.failure.text}`);
      return;
    }
    download(file.bytes);
    setSaid(`Your browser downloads the case as ${FILE_NAME}.`);
  };
  return (
    <>
      <button type="button" class="quiet" onClick={start}>Save as a case file</button>
      <span>
        A case file holds the whole message and the DNS answers. Anyone who opens it can read them.
      </span>
      <p role="status">{said}</p>
    </>
  );
}
