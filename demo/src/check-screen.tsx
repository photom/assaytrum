// The check screen: the message, how it arrived, and where DNS answers come from.

import { useRef, useState } from 'preact/hooks';
import { EXAMPLES } from './examples.ts';
import { fromExample, withFile } from './form.ts';
import type { DnsSource, Form } from './form.ts';
import type { Envelope } from './model.ts';
import type { Failure } from './run.ts';

interface Props {
  form: Form;
  failure: Failure | undefined;
  change: (part: Partial<Form>) => void;
  check: () => void;
  later: (part: string) => void;
}

const SOURCES: [DnsSource, string][] = [
  ['pasted', 'Pasted records'], ['cloudflare', 'Cloudflare'], ['google', 'Google'],
];

/** The control that a failure is about. */
function placeOf(failure: Failure | undefined): 'message' | 'clientIp' | 'records' | 'check' {
  switch (failure?.code) {
    case 'demo.empty':
      return 'message';
    case 'demo.client_ip':
      return 'clientIp';
    default:
      return failure?.code.startsWith('document.') === true ? 'records' : 'check';
  }
}

function FailureText({ failure, id }: { failure: Failure; id: string }) {
  const text = failure.code === 'document.line_invalid' && failure.line !== undefined
    ? `Line ${failure.line} isn't a record. Write one record per line, such as: void.test. TXT "v=spf1 -all"`
    : failure.code === 'demo.client_ip'
      ? 'This isn\'t an IPv4 or IPv6 address.'
      : failure.text;
  return <p class="failure" id={id} role="alert">{text}</p>;
}

/** `time` in words, such as `15 January 2027, 08:01 UTC`. */
function timeText(time: number): string {
  const text = new Intl.DateTimeFormat('en-GB', {
    dateStyle: 'long', timeStyle: 'short', timeZone: 'UTC',
  }).format(new Date(time * 1000));
  return `${text.replace(' at ', ', ')} UTC`;
}

function MessagePart({ form, failure, change }: Omit<Props, 'check' | 'later'>) {
  const picker = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const { file } = form;
  const failed = failure !== undefined && placeOf(failure) === 'message';
  const open = async (chosen: File | undefined): Promise<void> => {
    if (chosen !== undefined) {
      change(withFile(form, chosen.name, new Uint8Array(await chosen.arrayBuffer())));
    }
  };
  return (
    <section class="message-part">
      <div class="part-head">
        <label for="message">Message</label>
        <button type="button" class="quiet" onClick={() => picker.current?.click()}>
          Open an .eml file
        </button>
        <input
          ref={picker} type="file" accept=".eml,message/rfc822" hidden
          onChange={(event) => {
            void open(event.currentTarget.files?.[0]);
            event.currentTarget.value = '';
          }}
        />
      </div>
      <textarea
        id="message" class={over ? 'code-box big over' : 'code-box big'} spellcheck={false}
        value={form.text} aria-invalid={failed}
        aria-describedby={failed ? 'message-failure' : 'message-note'}
        onInput={(event) => change({ text: event.currentTarget.value, file: undefined })}
        onDragOver={(event) => {
          event.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(event) => {
          event.preventDefault();
          setOver(false);
          void open(event.dataTransfer?.files[0]);
        }}
      />
      {failed && <FailureText failure={failure} id="message-failure" />}
      {file === undefined
        ? (
          <p class="muted" id="message-note">
            Pasting doesn't keep the original line endings. To check the exact bytes, open the .eml
            file, or drop it on the box.
          </p>
        )
        : (
          <p class="muted" id="message-note" role="status">
            {file.convert
              ? `Checking ${file.name} with converted line endings.`
              : `Checking the exact bytes of ${file.name}.`}
            {' '}If you edit the text here, the original line endings are lost.
          </p>
        )}
      {file !== undefined && file.bareLf > 0 && (
        <fieldset class="line-endings">
          <legend>
            {file.bareLf === 1
              ? '1 line break in this file isn\'t CRLF, which mail uses.'
              : `${file.bareLf} line breaks in this file aren't CRLF, which mail uses.`}
          </legend>
          <label class="choice">
            <input
              type="radio" name="line-endings" checked={file.convert}
              onChange={() => change({ file: { ...file, convert: true } })}
            />
            <span>Convert them to CRLF</span>
          </label>
          <label class="choice">
            <input
              type="radio" name="line-endings" checked={!file.convert}
              onChange={() => change({ file: { ...file, convert: false } })}
            />
            <span>Check the bytes as they are</span>
          </label>
        </fieldset>
      )}
      <div class="options">
        <label class="choice">
          <input
            type="checkbox" checked={form.timeChecks}
            onChange={(event) => change({ timeChecks: event.currentTarget.checked })}
          />
          <span>Check dates and expiry. Turn this off for old messages.</span>
        </label>
        <div class="rules">
          <label for="rules">DMARC rules</label>
          <select id="rules">
            <option>RFC 9989 (current)</option>
            <option disabled>RFC 7489 (older)</option>
          </select>
        </div>
      </div>
      <p class="muted time">
        {form.time === undefined
          ? 'Dates are compared with the current time.'
          : (
            <>
              Dates are compared with {timeText(form.time)}, a minute after the example was signed.{' '}
              <button type="button" class="link" onClick={() => change({ time: undefined })}>
                Use the current time
              </button>
            </>
          )}
      </p>
    </section>
  );
}

function Arrival({ form, failure, change }: Omit<Props, 'check' | 'later'>) {
  const failed = failure !== undefined && placeOf(failure) === 'clientIp';
  const input = (part: keyof Envelope, label: string, wide: boolean) => (
    <div class={wide ? 'field wide' : 'field'}>
      <label for={part}>{label}</label>
      <input
        id={part} value={form.envelope[part]} autocomplete="off" spellcheck={false}
        placeholder={part === 'rcptTo' ? 'bob@next.test, carol@next.test' : undefined}
        aria-invalid={part === 'clientIp' && failed}
        aria-describedby={part === 'clientIp' && failed ? 'clientIp-failure' : undefined}
        onInput={(event) =>
          change({ envelope: { ...form.envelope, [part]: event.currentTarget.value } })}
      />
    </div>
  );
  return (
    <fieldset class="arrival">
      <legend>How it arrived</legend>
      <p class="muted">SPF and DKIM2 need these. DKIM works without them.</p>
      <div class="fields">
        {input('clientIp', 'Client IP address', false)}
        {input('helo', 'HELO name', false)}
        {failed && <FailureText failure={failure} id="clientIp-failure" />}
        {input('mailFrom', 'MAIL FROM', true)}
        {input('rcptTo', 'RCPT TO', true)}
      </div>
    </fieldset>
  );
}

function Dns({ form, failure, change }: Omit<Props, 'check' | 'later'>) {
  const failed = failure !== undefined && placeOf(failure) === 'records';
  const provider = SOURCES.find(([source]) => source === form.dns)?.[1];
  return (
    <fieldset class="dns">
      <legend>Where DNS answers come from</legend>
      <div class="switch thirds">
        {SOURCES.map(([source, label]) => (
          <button
            key={source} type="button" aria-pressed={source === form.dns}
            onClick={() => change({ dns: source })}
          >
            {label}
          </button>
        ))}
      </div>
      {form.dns === 'pasted'
        ? (
          <>
            <label for="records" class="muted">
              {form.example === undefined
                ? 'One record per line. A name that isn\'t here doesn\'t exist, and nothing is sent.'
                : 'The example brings its own records, so nothing is sent.'}
            </label>
            <textarea
              id="records" class="code-box small" spellcheck={false} value={form.records}
              aria-invalid={failed} aria-describedby={failed ? 'records-failure' : undefined}
              onInput={(event) => change({ records: event.currentTarget.value })}
            />
            {failed && <FailureText failure={failure} id="records-failure" />}
          </>
        )
        : (
          <>
            <p class="muted">
              <strong>{provider}</strong> will see the domain names that this check looks up, and your
              own IP address. If a name would hold part of an email address, you decide first.
            </p>
            <p class="failure">Lookups aren't built yet. Paste the records for now.</p>
          </>
        )}
    </fieldset>
  );
}

export function CheckScreen(props: Props) {
  const { form, failure, change, check, later } = props;
  return (
    <>
      <div class="band">
        <h1 tabIndex={-1}>See why a message passes or fails</h1>
        <p class="lead">
          Check SPF, DKIM, DKIM2 and DMARC in this browser, and follow each decision to the section
          of the RFC behind it.
        </p>
        <div class="examples">
          <span>Start with an example:</span>
          {EXAMPLES.map((example) => (
            <button
              key={example.id} type="button" aria-pressed={form.example === example.id}
              onClick={() => change(fromExample(example))}
            >
              {example.label}
            </button>
          ))}
          <button type="button" class="saved" onClick={() => later('Opening a saved case')}>
            Open a saved case
          </button>
        </div>
      </div>
      <main class="form">
        <MessagePart form={form} failure={failure} change={change} />
        <section class="side">
          <Arrival form={form} failure={failure} change={change} />
          <Dns form={form} failure={failure} change={change} />
          <div class="submit">
            <button
              type="button" class="go" disabled={form.dns !== 'pasted'} onClick={check}
            >
              Check message
            </button>
            <span class="muted">The message never leaves this browser.</span>
          </div>
          {failure !== undefined && placeOf(failure) === 'check' && (
            <FailureText failure={failure} id="check-failure" />
          )}
        </section>
      </main>
    </>
  );
}

