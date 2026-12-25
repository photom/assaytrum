// The check screen: the message, how it arrived, and where DNS answers come from.

import { useRef, useState } from 'preact/hooks';
import { UnknownOptions } from './case-view.tsx';
import { EXAMPLES } from './examples.ts';
import { FilePicker } from './file-picker.tsx';
import { fromExample, withFile } from './form.ts';
import type { DnsSource, Form, OpenedCase } from './form.ts';
import { visible } from './message.ts';
import type { Envelope } from './model.ts';
import { PROVIDERS, providerOf } from './providers.ts';
import type { Failure } from './run.ts';
import { COPY } from './suffixes.ts';

/** The day of the copy of the Public Suffix List, such as `2026-12-23`. The build gives it. */
declare const SUFFIX_LIST_DAY: string;

interface Props {
  form: Form;
  failure: Failure | undefined;
  /** The names that went out to the DNS provider and have no response yet, or nothing when no
   * check with lookups runs. */
  names: string[] | undefined;
  /** What the running check waits for besides DNS, or how the last one ended without a result. */
  status: string;
  change: (part: Partial<Form>) => void;
  openCase: (file: File) => void;
  check: () => void;
  stop: () => void;
}

/** What the parts of the form need. */
type FormProps = Pick<Props, 'form' | 'failure' | 'change'>;

const CASE: [DnsSource, string] = ['case', 'Case file'];
const SOURCES: [DnsSource, string][] = [
  ['pasted', 'Pasted records'], ['cloudflare', PROVIDERS.cloudflare.name],
  ['google', PROVIDERS.google.name],
];

/** The control that a failure is about. */
function placeOf(
  failure: Failure | undefined,
): 'case' | 'message' | 'rules' | 'clientIp' | 'records' | 'check' {
  switch (failure?.code) {
    case 'demo.case':
      return 'case';
    case 'demo.empty':
      return 'message';
    case 'demo.suffix_list':
      return 'rules';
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

/** `day` in words, such as `23 December 2026`. */
function dayText(day: string): string {
  return new Intl.DateTimeFormat('en-GB', { dateStyle: 'long', timeZone: 'UTC' })
    .format(new Date(day));
}

/** `time` in words, such as `15 January 2027, 08:01 UTC`. */
function timeText(time: number): string {
  const text = new Intl.DateTimeFormat('en-GB', {
    dateStyle: 'long', timeStyle: 'short', timeZone: 'UTC',
  }).format(new Date(time * 1000));
  return `${text.replace(' at ', ', ')} UTC`;
}

/** The specification that DMARC follows, and the list that RFC 7489 needs (DEM-009). */
function Rules({ form, failure, change }: FormProps) {
  const failed = failure !== undefined && placeOf(failure) === 'rules';
  return (
    <div class="rules">
      <label for="rules">DMARC rules</label>
      <select
        id="rules" value={form.rfc7489 ? '7489' : '9989'} aria-invalid={failed}
        aria-describedby={failed ? 'rules-failure' : undefined}
        onChange={(event) => change({ rfc7489: event.currentTarget.value === '7489' })}
      >
        <option value="9989">RFC 9989 (current)</option>
        <option value="7489">RFC 7489 (older)</option>
      </select>
      {failed && <FailureText failure={failure} id="rules-failure" />}
      {form.rfc7489 && form.dns !== 'case' && (
        <p class="muted">
          RFC 7489 needs a list of the names below which people register domains, such as co.uk. This
          page uses its copy of the <a href={COPY}>Public Suffix List</a> of{' '}
          {dayText(SUFFIX_LIST_DAY)}. The list is under the{' '}
          <a href="https://www.mozilla.org/MPL/2.0/" target="_blank" rel="noreferrer">
            Mozilla Public License 2.0
          </a>.
        </p>
      )}
    </div>
  );
}

function MessagePart({ form, failure, change }: FormProps) {
  const [over, setOver] = useState(false);
  const { file } = form;
  const failed = failure !== undefined && placeOf(failure) === 'message';
  const open = async (chosen: File): Promise<void> => {
    change(withFile(form, chosen.name, new Uint8Array(await chosen.arrayBuffer())));
  };
  return (
    <section class="message-part">
      <div class="part-head">
        <label for="message">Message</label>
        <FilePicker
          label="Open an .eml file" look="quiet" accept=".eml,message/rfc822"
          open={(chosen) => void open(chosen)}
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
          const [dropped] = event.dataTransfer?.files ?? [];
          if (dropped !== undefined) {
            void open(dropped);
          }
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
              ? `Checking ${visible(file.name)} with converted line endings.`
              : `Checking the exact bytes of ${visible(file.name)}.`}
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
        <Rules form={form} failure={failure} change={change} />
      </div>
      <p class="muted time">
        {form.time === undefined
          ? 'Dates are compared with the current time.'
          : (
            <>
              Dates are compared with {timeText(form.time)},{' '}
              {form.opened === undefined
                ? 'a minute after the example was signed' : 'the time of the saved check'}.{' '}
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

/** The records that a user pastes, or that an example brings. */
function Records({ form, failure, change }: FormProps) {
  const failed = failure !== undefined && placeOf(failure) === 'records';
  return (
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
  );
}

function CaseAnswers({ opened }: { opened: OpenedCase }) {
  return (
    <>
      <p class="muted">
        The answers come from <strong>{visible(opened.name)}</strong>, so nothing is sent. A question
        without an answer in the file gives a temporary error.
      </p>
      <UnknownOptions names={opened.unknownOptions} />
    </>
  );
}

function ProviderNote({ name, form }: { name: string; form: Form }) {
  return (
    <>
      <p class="muted">
        <strong>{name}</strong> will see the domain names that this check looks up, and your own IP
        address. Some of these names can hold the client IP address that you entered. If a name
        would hold part of an email address, you decide first.
      </p>
      {form.example !== undefined && (
        <p class="muted">
          The names of this example end in .test, so {name} doesn't know them. The pasted records do.
        </p>
      )}
    </>
  );
}

function Dns({ form, failure, change }: FormProps) {
  const { dns, opened } = form;
  const provider = providerOf(dns);
  const sources = opened === undefined ? SOURCES : [CASE, ...SOURCES];
  return (
    <fieldset class="dns">
      <legend>Where DNS answers come from</legend>
      <div class={opened === undefined ? 'switch parts' : 'switch parts four'}>
        {sources.map(([source, label]) => (
          <button
            key={source} type="button" aria-pressed={source === dns}
            onClick={() => change({ dns: source })}
          >
            {label}
          </button>
        ))}
      </div>
      {dns === 'pasted' && <Records form={form} failure={failure} change={change} />}
      {dns === 'case' && opened !== undefined && <CaseAnswers opened={opened} />}
      {provider !== undefined && <ProviderNote name={provider.name} form={form} />}
    </fieldset>
  );
}

/** The button that starts a check, and the names that the check looks up. */
function Submit(
  { form, names, status, check, stop }: Omit<Props, 'failure' | 'change' | 'openCase'>,
) {
  const provider = providerOf(form.dns)?.name ?? '';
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
      <p class="progress" role="status">{isAsking ? `Asking ${provider} for:` : status}</p>
      {isAsking && (
        <ul class="names">{names.map((name) => <li key={name}>{visible(name)}</li>)}</ul>
      )}
    </div>
  );
}

export function CheckScreen(props: Props) {
  const { form, failure, change, openCase } = props;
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
          <FilePicker
            label="Open a saved case" look="saved" accept=".json,application/json" open={openCase}
          />
          {failure !== undefined && placeOf(failure) === 'case' && (
            <FailureText failure={failure} id="case-failure" />
          )}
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

