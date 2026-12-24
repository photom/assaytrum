// The page: the check screen, and the result screen after a check.

import { useEffect, useRef, useState } from 'preact/hooks';
import { CheckScreen } from './check-screen.tsx';
import { EXAMPLES } from './examples.ts';
import { NO_ENVELOPE, fromExample, messageOf, timeOf } from './form.ts';
import type { Form } from './form.ts';
import { Header } from './header.tsx';
import type { Envelope, Result } from './model.ts';
import { ResultScreen } from './result-screen.tsx';
import { runCheck } from './run.ts';
import type { Failure } from './run.ts';

interface Shown {
  result: Result;
  message: Uint8Array;
  envelope: Envelope;
}

const EMPTY: Form = {
  example: undefined, text: '', file: undefined, envelope: NO_ENVELOPE, dns: 'pasted', records: '',
  time: undefined, timeChecks: true,
};

function firstForm(): Form {
  const [example] = EXAMPLES;
  return example === undefined ? EMPTY : fromExample(example);
}

/** Puts the focus on the control that a failure is about, once the page shows it. */
function focusFailure(): void {
  requestAnimationFrame(() => {
    document.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  });
}

export function App() {
  const [form, setForm] = useState(firstForm);
  const [shown, setShown] = useState<Shown | undefined>();
  const [failure, setFailure] = useState<Failure | undefined>();
  const [notice, setNotice] = useState('');
  const wasShown = useRef(false);

  // The back button of the browser goes from the result to the check screen.
  useEffect(() => {
    const back = (): void => setShown(undefined);
    addEventListener('popstate', back);
    return () => removeEventListener('popstate', back);
  }, []);
  useEffect(() => {
    document.title = shown === undefined ? 'Check a message - assaytrum' : 'Result - assaytrum';
    scrollTo(0, 0);
    // Back on the check screen, the focus goes to its heading. The first load leaves it alone.
    if (shown === undefined && wasShown.current) {
      document.querySelector<HTMLElement>('h1')?.focus({ preventScroll: true });
    }
    wasShown.current = shown !== undefined;
  }, [shown]);

  const change = (part: Partial<Form>): void => {
    // A changed example isn't the example any more, but it keeps the time that the page shows.
    const edited = part.example === undefined
      && (part.text ?? part.envelope ?? part.records) !== undefined;
    setForm({ ...form, ...part, ...(edited ? { example: undefined } : {}) });
    setFailure(undefined);
    setNotice('');
  };
  const check = (): void => {
    const message = messageOf(form);
    if (message.length === 0) {
      setFailure({
        code: 'demo.empty', text: 'Paste a message, or open an .eml file.', line: undefined,
      });
      focusFailure();
      return;
    }
    const { envelope, records, timeChecks } = form;
    const outcome = runCheck({ message, envelope, records, time: timeOf(form), timeChecks });
    if ('failure' in outcome) {
      setFailure(outcome.failure);
      focusFailure();
      return;
    }
    setFailure(undefined);
    setNotice('');
    setShown({ result: outcome.result, message, envelope });
    history.pushState(null, '', '#result');
  };
  const later = (part: string): void => setNotice(`${part} isn't built yet.`);

  return (
    <div class="page">
      <div class="band head">
        <Header later={later} />
        <p class="notice" role="status">{notice}</p>
      </div>
      {shown === undefined
        ? <CheckScreen form={form} failure={failure} change={change} check={check} later={later} />
        : <ResultScreen {...shown} edit={() => history.back()} later={later} />}
      <footer>
        The fonts are Atkinson Hyperlegible Next and Mono, under the SIL Open Font License 1.1 (
        <a href="licenses/atkinson-hyperlegible-next.txt">Next</a>,{' '}
        <a href="licenses/atkinson-hyperlegible-mono.txt">Mono</a>). The licenses of the code are in
        three lists: <a href="licenses/npm-packages.txt">npm packages</a>,{' '}
        <a href="licenses/rust-crates.txt">Rust crates</a> and{' '}
        <a href="licenses/rust-library.html">Rust's standard library</a>.
      </footer>
    </div>
  );
}
