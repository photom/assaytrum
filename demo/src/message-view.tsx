// The envelope and the message, with the part that the chosen step read.

import { useEffect, useRef, useState } from 'preact/hooks';
import type { Highlight } from './highlight.ts';
import { visible } from './message.ts';
import type { Message } from './message.ts';
import type { Envelope } from './model.ts';

/** The lines that the page draws before the user asks for all of them. */
export const FIRST_LINES = 500;

const ENVELOPE: [keyof Envelope, string][] = [
  ['clientIp', 'Client IP'], ['helo', 'HELO'], ['mailFrom', 'MAIL FROM'], ['rcptTo', 'RCPT TO'],
];

/** A line with a long run of base64, such as a hash, breaks anywhere. Other lines keep words whole. */
const LONG_RUN = /[A-Za-z0-9+/=]{24}/;

export function LineText({ text }: { text: string }) {
  return <span class={LONG_RUN.test(text) ? 'text long' : 'text'}>{visible(text)}</span>;
}

interface Props {
  message: Message;
  envelope: Envelope;
  highlight: Highlight;
}

export function MessageView({ message, envelope, highlight }: Props) {
  const [whole, setWhole] = useState(false);
  const last = [...highlight.parts].reduce<number>(
    (most, part) => (typeof part === 'number' ? Math.max(most, part) : most), 0,
  );
  useEffect(() => {
    if (last > FIRST_LINES) {
      setWhole(true);
    }
  }, [last]);
  // The first marked line comes into view inside the box, and the page itself doesn't move.
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const line = box.current?.querySelector<HTMLElement>('.marked');
    if (box.current !== null && line !== null && line !== undefined) {
      box.current.scrollTop = Math.max(0, line.offsetTop - 60);
    }
  }, [highlight, whole]);
  const lines = whole ? message.lines : message.lines.slice(0, FIRST_LINES);
  const classOf = (part: keyof Envelope | number): string =>
    highlight.parts.has(part) ? 'row marked' : 'row';
  return (
    <section class="message" aria-labelledby="message-heading">
      <h2 id="message-heading">Message</h2>
      <p class="note" aria-live="polite">{highlight.note}</p>
      <div class="source" ref={box}>
        <div class="envelope">
          {ENVELOPE.map(([part, label]) => (
            <div key={part} class={classOf(part)}>
              <span class="label">{label}</span>
              <span class="text">{visible(envelope[part]) || '(not given)'}</span>
            </div>
          ))}
        </div>
        {lines.map((line) => (
          <div key={line.number} class={classOf(line.number)}>
            <span class="number">{line.number}</span>
            <LineText text={line.text} />
          </div>
        ))}
      </div>
      {lines.length < message.lines.length && (
        <button type="button" class="quiet" onClick={() => setWhole(true)}>
          Show all {message.lines.length} lines
        </button>
      )}
    </section>
  );
}
