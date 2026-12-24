// The check screen: the message, how it arrived, and where DNS answers come from.

import { useRef, useState } from 'preact/hooks';
import { EXAMPLES } from './examples.ts';
import { fromExample, withFile } from './form.ts';
import type { DnsSource, Form } from './form.ts';
import { visible } from './message.ts';
import type { Envelope } from './model.ts';
import { PROVIDERS } from './providers.ts';
import type { Failure } from './run.ts';

interface Props {
  form: Form;
  failure: Failure | undefined;
  /** The names that went out to the DNS provider and have no response yet, or nothing when no
   * check with lookups runs. */
  names: string[] | undefined;
  /** How the last check with lookups ended, when it gave no result. */
  ending: string;
  change: (part: Partial<Form>) => void;
  check: () => void;
  stop: () => void;
  later: (part: string) => void;
}

/** What the parts of the form need. */
type FormProps = Pick<Props, 'form' | 'failure' | 'change'>;

const SOURCES: [DnsSource, string][] = [
  ['pasted', 'Pasted records'], ['cloudflare', PROVIDERS.cloudflare.name],
  ['google', PROVIDERS.google.name],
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

function MessagePart({ form, failure, change }: FormProps) {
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

function Arrival({ form, failure, change }: FormProps) {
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

function Dns({ form, failure, change }: FormProps) {
  const failed = failure !== undefined && placeOf(failure) === 'records';
  const provider = form.dns === 'pasted' ? undefined : PROVIDERS[form.dns].name;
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
      {provider === undefined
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
            {form.example !== undefined && (
              <p class="muted">
                The names of this example end in .test, so {provider} doesn't know them. The pasted
                records do.
              </p>
            )}
          </>
        )}
    </fieldset>
  );
}

/** The button that starts a check, and the names that the check looks up. */
function Submit({ form, names, ending, check, stop }: Omit<Props, 'failure' | 'change' | 'later'>) {
  const provider = form.dns === 'pasted' ? '' : PROVIDERS[form.dns].name;
  const isRunning = names !== undefined;
  const isAsking = names !== undefined && names.length > 0;
  const start = useRef<HTMLButtonElement>(null);
  return (
    <div class="submit">
      <button type="button" class="go" ref={start} aria-disabled={isRunning} onClick={check}>
        Check message
      </button>
      {isRunning && (
        <button
          type="button" class="quiet"
          onClick={() => {
            stop();
            // This button goes away with the check, so the focus goes back to the first one.
            start.current?.focus();
          }}
        >
          Stop the check
        </button>
      )}
      <span class="muted">The message never leaves this browser.</span>
      <p class="progress" role="status">{isAsking ? `Asking ${provider} for:` : ending}</p>
      {isAsking && (
        <ul class="names">{names.map((name) => <li key={name}>{visible(name)}</li>)}</ul>
      )}
    </div>
  );
}

export function CheckScreen(props: Props) {
  const { form, failure, change, later } = props;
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
          <Submit {...props} />
          {failure !== undefined && placeOf(failure) === 'check' && (
            <FailureText failure={failure} id="check-failure" />
          )}
        </section>
      </main>
    </>
  );
}

