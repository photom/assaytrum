// The sign screen: a message, its signature and a test key, then the signed message and the DNS
// record of the key (DEM-019).

import type { ComponentChild } from 'preact';
import { useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { download } from './download.ts';
import { splitMessage, visible } from './message.ts';
import type { Line } from './message.ts';
import { FIRST_LINES, LineText } from './message-view.tsx';
import { KEY_TYPES, placeOf, reasonOf, sign } from './sign.ts';
import type { KeyType, Place, SignForm, SignatureKind, Signed, Signing } from './sign.ts';

const FILE_NAME = 'signed-message.eml';

const KINDS: [SignatureKind, string][] = [['dkim', 'DKIM'], ['dkim2', 'DKIM2']];

const KEY_LABELS: Record<KeyType, string> = {
  ed25519: 'Ed25519',
  rsa: 'RSA, 2048 bits',
  nistp384: 'P-384',
  mldsa44: 'ML-DSA-44, made for quantum-safe signatures',
};

interface Props {
  signing: Signing;
  update: (next: (now: Signing) => Signing) => void;
  check: (signed: Signed) => void;
}

/** What the parts of the form need. */
interface PartProps {
  form: SignForm;
  change: (part: Partial<SignForm>) => void;
  /** The attributes of the control at `place`, which point to the failure if that is there. */
  marks: (place: Place) => { 'aria-invalid': boolean; 'aria-describedby': string | undefined };
  /** The failure, if it is about the control at `place`. */
  failureAt: (place: Place) => ComponentChild;
}

function SignatureParts({ form, change, marks, failureAt }: PartProps) {
  const input = (part: 'domain' | 'selector' | 'mailFrom' | 'rcptTo', label: string) => (
    <div class="field">
      <label for={part}>{label}</label>
      <input
        id={part} value={form[part]} autocomplete="off" spellcheck={false} {...marks(part)}
        onInput={(event) => change({ [part]: event.currentTarget.value })}
      />
      {failureAt(part)}
    </div>
  );
  return (
    <fieldset>
      <legend>Signature</legend>
      <div class="switch parts two">
        {KINDS.map(([kind, label]) => (
          <button
            key={kind} type="button" aria-pressed={kind === form.kind}
            onClick={() => change({ kind, keyType: 'ed25519' })}
          >
            {label}
          </button>
        ))}
      </div>
      <div class="fields">
        {input('domain', 'Domain')}
        {input('selector', 'Selector')}
        {form.kind === 'dkim2' && (
          <>
            {input('mailFrom', 'MAIL FROM')}
            {input('rcptTo', 'RCPT TO')}
            <p class="muted">A DKIM2 signature holds MAIL FROM and RCPT TO.</p>
          </>
        )}
      </div>
    </fieldset>
  );
}

function KeyParts(
  { form, change, marks, failureAt, waiting, status, start }: PartProps & {
    waiting: boolean;
    status: string;
    start: () => void;
  },
) {
  const pastes = form.pasted !== undefined;
  return (
    <fieldset>
      <legend>Key</legend>
      {pastes
        ? (
          <>
            <label for="pasted" class="muted">
              A private key for Ed25519, RSA, P-384 or ML-DSA-44, with its BEGIN and END lines, or an
              Ed25519 key as Base64 alone.
            </label>
            <textarea
              id="pasted" class="code-box small" autocomplete="off" spellcheck={false}
              value={form.pasted} {...marks('pasted')}
              onInput={(event) => change({ pasted: event.currentTarget.value })}
            />
            {failureAt('pasted')}
          </>
        )
        : KEY_TYPES[form.kind].map((keyType) => (
          <label key={keyType} class="choice">
            <input
              type="radio" name="key-type" checked={keyType === form.keyType}
              onChange={() => change({ keyType })}
            />
            <span>{KEY_LABELS[keyType]}</span>
          </label>
        ))}
      <div class="answers">
        <button type="button" class="go" aria-disabled={waiting} onClick={start}>
          {pastes ? 'Sign with this key' : 'Generate a key and sign'}
        </button>
        <button
          type="button" class="quiet" onClick={() => change({ pasted: pastes ? undefined : '' })}
        >
          {pastes ? 'Generate a key instead' : 'Paste a test key'}
        </button>
      </div>
      {failureAt('key')}
      <p class="muted" role="status">{status}</p>
    </fieldset>
  );
}

/** The signed message, with the new fields marked. */
function SignedText({ signed }: { signed: Signed }) {
  const [whole, setWhole] = useState(false);
  const { lines, fields } = useMemo(() => splitMessage(signed.message), [signed]);
  const isNew = ({ start }: { start: number }): boolean => start < signed.added;
  const added = lines.filter(isNew);
  const rest = lines.slice(added.length, whole ? lines.length : FIRST_LINES);
  const count = fields.filter(isNew).length;
  const textOf = (part: Line[]) => part.map(({ number, text }) => (
    <LineText key={number} text={text} />
  ));
  return (
    <>
      <div class="source">
        <mark>{textOf(added)}</mark>
        <div>{textOf(rest)}</div>
      </div>
      {added.length + rest.length < lines.length && (
        <button type="button" class="quiet" onClick={() => setWhole(true)}>
          Show all {lines.length} lines
        </button>
      )}
      <p class="muted">
        Highlighted: the {count === 1 ? 'field' : `${count} fields`} that signing added.
      </p>
    </>
  );
}

function SignedMessage(
  { signed, changed, check }: { signed: Signed; changed: boolean; check: () => void },
) {
  const [said, setSaid] = useState('');
  useLayoutEffect(() => setSaid(''), [signed]);
  const save = (): void => {
    download(signed.message, FILE_NAME, 'message/rfc822');
    setSaid(`Your browser downloads the message as ${FILE_NAME}.`);
  };
  const copy = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(signed.record);
      setSaid('The record is in the clipboard.');
    } catch {
      setSaid('Your browser didn\'t let this page copy the record. Select its text to copy it.');
    }
  };
  return (
    <section class="signed">
      <div>
        <div class="part-head">
          <h2 id="signed-heading" tabIndex={-1}>Signed message</h2>
          <button type="button" class="quiet" onClick={save}>Download .eml</button>
        </div>
        {changed && (
          <p class="warning" role="status">
            You changed the form after signing. This message is from before the change.
          </p>
        )}
        <SignedText signed={signed} />
      </div>
      <div>
        <div class="part-head">
          <h2>DNS record for this key</h2>
          <button type="button" class="quiet" onClick={() => void copy()}>Copy record</button>
        </div>
        <p class="source record">{visible(signed.record)}</p>
      </div>
      <p role="status">{said}</p>
      <div class="submit">
        <button type="button" class="go" onClick={check}>Check this message</button>
        <span class="muted">
          The check uses the record above, so you don't have to publish it.
        </span>
      </div>
    </section>
  );
}

export function SignScreen({ signing, update, check }: Props) {
  const { form, signed, changed, waiting, failure, status } = signing;
  const place = failure && placeOf(failure, form);

  // After a signing the focus goes to the signed message, or to the control that has to change.
  const before = useRef(signing);
  useLayoutEffect(() => {
    if (failure !== undefined && before.current.failure !== failure) {
      document.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
    } else if (before.current.signed !== signed) {
      document.getElementById('signed-heading')?.focus();
    }
    before.current = signing;
  }, [signing]);

  const change = (part: Partial<SignForm>): void => update((now) => ({
    ...now, form: { ...now.form, ...part }, changed: true, waiting: false, failure: undefined,
    status: now.waiting ? 'The signing stopped, because the form changed.' : '',
  }));
  const start = async (): Promise<void> => {
    if (waiting) {
      return;
    }
    const isSlow = form.keyType === 'rsa' && form.pasted === undefined;
    update((now) => ({
      ...now, waiting: true, failure: undefined, status: isSlow ? 'Making an RSA key.' : '',
    }));
    const outcome = await sign(form);
    // The form can change during the wait, and then nobody asks for this message any more.
    update((now) => (now.form !== form ? now : {
      ...now, ...outcome, waiting: false, status: '', changed: now.changed && 'failure' in outcome,
    }));
  };
  const marks: PartProps['marks'] = (at) => ({
    'aria-invalid': at === place, 'aria-describedby': at === place ? `${at}-failure` : undefined,
  });
  const failureAt = (at: Place): ComponentChild => {
    if (failure === undefined || at !== place) {
      return null;
    }
    const { said, library } = reasonOf(failure);
    return (
      <p class="failure" id={`${at}-failure`} role="alert">
        {said}
        {library !== undefined && <span class="code">{library}</span>}
      </p>
    );
  };
  const part = { form, change, marks, failureAt };
  return (
    <>
      <div class="band">
        <h1 tabIndex={-1}>Sign a message with a test key</h1>
        <p class="lead long">
          The key stays in this page and is gone when you close it. Don't paste a key that signs real
          mail.
        </p>
      </div>
      <main class="form signing">
        <section class="to-sign">
          <div>
            <div class="part-head"><label for="text">Message</label></div>
            <textarea
              id="text" class="code-box letter" spellcheck={false} value={form.text}
              {...marks('text')}
              onInput={(event) => change({ text: event.currentTarget.value })}
            />
            {failureAt('text')}
          </div>
          <SignatureParts {...part} />
          <KeyParts {...part} waiting={waiting} status={status} start={() => void start()} />
        </section>
        {signed === undefined
          ? (
            <section class="signed">
              <p class="muted">
                The signed message and the DNS record of its key appear here after you sign.
              </p>
            </section>
          )
          : <SignedMessage signed={signed} changed={changed} check={() => check(signed)} />}
      </main>
    </>
  );
}
