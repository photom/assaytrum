// The page: the check screen, and the result screen after a check.

import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { AskDialog } from './ask-dialog.tsx';
import { caseOf, openCase } from './cases.ts';
import type { CaseFile } from './cases.ts';
import { CheckScreen } from './check-screen.tsx';
import type { Disclosure } from './disclosure.ts';
import { EXAMPLES } from './examples.ts';
import { NO_ENVELOPE, fromExample, givenMessage, requestOf } from './form.ts';
import type { Form, OpenedCase } from './form.ts';
import { Header } from './header.tsx';
import { checkWithLookups } from './lookup.ts';
import type { Decision } from './lookup.ts';
import { visible } from './message.ts';
import type { Envelope, Result } from './model.ts';
import { ResultScreen } from './result-screen.tsx';
import { providerOf } from './providers.ts';
import type { Provider } from './providers.ts';
import { runCheck } from './run.ts';
import type { Failure, Outcome, Request } from './run.ts';
import { needsSuffixes, withSuffixes } from './suffixes.ts';

interface Shown {
  result: Result;
  message: Uint8Array;
  envelope: Envelope;
  /** The case that the result comes from, if it comes from one. */
  replayed: OpenedCase | undefined;
  save: () => CaseFile;
}

/** A name that waits for the decision of the user. */
interface Asked {
  provider: string;
  disclosure: Disclosure;
  decide: (decision: Decision) => void;
}

const EMPTY: Form = {
  example: undefined, text: '', file: undefined, opened: undefined, envelope: NO_ENVELOPE,
  dns: 'pasted', records: '', time: undefined, timeChecks: true, rfc7489: false,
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

/** Runs the checks that load something, and says what they wait for: the list of public suffixes, or
 * the answers of a DNS provider. */
function useNetwork() {
  const [names, setNames] = useState<string[] | undefined>();
  const [asked, setAsked] = useState<Asked | undefined>();
  const [status, setStatus] = useState('');
  const running = useRef<AbortController | undefined>(undefined);

  const look = async (
    request: Request, provider: Provider | undefined,
  ): Promise<Outcome | undefined> => {
    const controller = new AbortController();
    running.current = controller;
    setNames([]);
    setStatus(needsSuffixes(request) ? 'Loading the Public Suffix List.' : '');
    const ask = (disclosure: Disclosure): Promise<Decision> => new Promise((resolve) => {
      setAsked({
        provider: provider?.name ?? '',
        disclosure,
        decide: (decision) => {
          setAsked(undefined);
          resolve(decision);
        },
      });
    });
    try {
      const stopped = new Promise<undefined>((resolve) => {
        controller.signal.addEventListener('abort', () => resolve(undefined));
      });
      const ready = await Promise.race([withSuffixes(request), stopped]);
      if (ready === undefined) {
        return undefined;
      }
      setStatus('');
      if ('failure' in ready) {
        return ready;
      }
      return provider === undefined
        ? runCheck(ready.request)
        : await checkWithLookups(
          ready.request, provider, { names: setNames, ask }, controller.signal,
        );
    } finally {
      running.current = undefined;
      setNames(undefined);
      setAsked(undefined);
    }
  };
  /** Ends the running check, if there is one, and shows `text` in place of its names. */
  const stop = (text: string): void => {
    setStatus(running.current === undefined ? '' : text);
    running.current?.abort();
  };
  return { names, asked, status, look, stop };
}

export function App() {
  const [form, setForm] = useState(firstForm);
  const [shown, setShown] = useState<Shown | undefined>();
  const [failure, setFailure] = useState<Failure | undefined>();
  const [notice, setNotice] = useState('');
  const wasShown = useRef(false);
  const { names, asked, status, look, stop } = useNetwork();

  // The back button of the browser goes from the result to the check screen.
  useEffect(() => {
    const back = (): void => setShown(undefined);
    addEventListener('popstate', back);
    return () => removeEventListener('popstate', back);
  }, []);
  // The focus moves before the browser draws the new screen, so no key press can come in between.
  useLayoutEffect(() => {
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
    stop('The check stopped, because the form changed.');
  };
  const show = (next: Shown): void => {
    setFailure(undefined);
    setNotice('');
    setShown(next);
    history.pushState(null, '', '#result');
  };
  const check = async (): Promise<void> => {
    if (names !== undefined) {
      return;
    }
    const given = givenMessage(form);
    if (given.bytes.length === 0) {
      setFailure({
        code: 'demo.empty', text: 'Paste a message, or open an .eml file.', line: undefined,
      });
      focusFailure();
      return;
    }
    const request = requestOf(form);
    const provider = providerOf(form.dns);
    const outcome = provider === undefined && !needsSuffixes(request)
      ? runCheck(request) : await look(request, provider);
    if (outcome === undefined) {
      return;
    }
    if ('failure' in outcome) {
      setFailure(outcome.failure);
      focusFailure();
      return;
    }
    const { result } = outcome;
    const { message, envelope } = request;
    const save = (): CaseFile => caseOf(given, request, result);
    show({ result, message, envelope, replayed: undefined, save });
  };
  const open = async (file: File): Promise<void> => {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const replay = openCase(file.name, bytes);
    if ('failure' in replay) {
      const text = `This page can't open ${visible(file.name)} as a case. ${replay.failure.text}`;
      setFailure({ code: 'demo.case', text, line: undefined });
      return;
    }
    stop('The check stopped, because the form changed.');
    const { form: next, message, result } = replay;
    setForm(next);
    show({
      result, message, envelope: next.envelope, replayed: next.opened, save: () => ({ bytes }),
    });
  };
  const later = (part: string): void => setNotice(`${part} isn't built yet.`);

  return (
    <div class="page">
      <div class="band head">
        <Header later={later} />
        <p class="notice" role="status">{notice}</p>
      </div>
      {shown === undefined
        ? (
          <CheckScreen
            form={form} failure={failure} names={names} status={status} change={change}
            openCase={(file) => void open(file)} check={() => void check()}
            stop={() => stop('You stopped the check.')}
          />
        )
        : <ResultScreen {...shown} edit={() => history.back()} />}
      {asked !== undefined && (
        <AskDialog key={asked.disclosure.name.map(({ text }) => text).join('')} {...asked} />
      )}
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
