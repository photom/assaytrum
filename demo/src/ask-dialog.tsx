// The question before a lookup sends part of an email address to a DNS provider (DEM-017).

import { useEffect, useRef, useState } from 'preact/hooks';
import type { Disclosure, Piece } from './disclosure.ts';
import type { Decision } from './lookup.ts';
import { visible } from './message.ts';

interface Props {
  provider: string;
  disclosure: Disclosure;
  decide: (decision: Decision) => void;
}

/** A name or a term, with the part of the address marked. */
function Marked({ pieces }: { pieces: Piece[] }) {
  return pieces.map(({ text, own }, index) => (
    own ? <mark key={index}>{visible(text)}</mark> : <span key={index}>{visible(text)}</span>
  ));
}

export function AskDialog({ provider, disclosure, decide }: Props) {
  const { name, term, domain } = disclosure;
  const dialog = useRef<HTMLDialogElement>(null);
  const [forRest, setForRest] = useState(false);
  useEffect(() => {
    const shown = dialog.current;
    shown?.showModal();
    // Closing gives the focus back to the control that had it before.
    return () => shown?.close();
  }, []);
  return (
    <dialog
      ref={dialog} class="ask" aria-labelledby="ask-heading" aria-describedby="ask-reason"
      onCancel={(event) => {
        // The Escape key takes the choice that sends nothing.
        event.preventDefault();
        decide({ send: false, forRest });
      }}
    >
      <h2 id="ask-heading">Send part of an email address to {provider}?</h2>
      <p id="ask-reason">
        The SPF record of {visible(domain)} asks for a lookup that holds the part before the @ of the
        MAIL FROM address.
      </p>
      <div>
        <p class="muted">{provider} would see this name</p>
        <p class="asked-name"><Marked pieces={name} /></p>
      </div>
      <div>
        <p class="muted">Because of this term in the record</p>
        <p class="asked-term"><Marked pieces={term} /></p>
      </div>
      <label class="choice">
        <input
          type="checkbox" checked={forRest}
          onChange={(event) => setForRest(event.currentTarget.checked)}
        />
        <span>Do the same for the rest of this check</span>
      </label>
      <div class="answers">
        <button
          type="button" class="go" autofocus onClick={() => decide({ send: false, forRest })}
        >
          Skip this lookup
        </button>
        <button type="button" class="quiet" onClick={() => decide({ send: true, forRest })}>
          Send this lookup
        </button>
      </div>
      <p class="muted">
        If you skip it, SPF shows as not completed because a lookup was skipped. DKIM still runs.
      </p>
    </dialog>
  );
}
