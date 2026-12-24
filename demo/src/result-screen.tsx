// The result screen: one sentence, the paths to the domain in From, then the steps (DEM-012).

import { useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { Replayed, SaveCase } from './case-view.tsx';
import type { CaseFile } from './cases.ts';
import type { OpenedCase } from './form.ts';
import { headline } from './headline.ts';
import { highlight } from './highlight.ts';
import { splitMessage } from './message.ts';
import { MessageView } from './message-view.tsx';
import type { Envelope, Result } from './model.ts';
import { firstChoice } from './routes.ts';
import { Dkim2, Routes } from './route-view.tsx';
import { StepsView } from './steps-view.tsx';
import { parentOf, stepAt } from './trace.ts';

interface Props {
  result: Result;
  message: Uint8Array;
  envelope: Envelope;
  /** The case that the result comes from, if it comes from one. */
  replayed: OpenedCase | undefined;
  save: () => CaseFile;
  edit: () => void;
}

/** `position` and every position above it. */
function lineage(position: string): string[] {
  const list: string[] = [];
  for (let at = position; at !== ''; at = parentOf(at)) {
    list.push(at);
  }
  return list;
}

export function ResultScreen({ result, message, envelope, replayed, save, edit }: Props) {
  const first = useMemo(() => firstChoice(result, envelope), [result, envelope]);
  const [chosen, setChosen] = useState(first);
  const [open, setOpen] = useState<ReadonlySet<string>>(() => new Set(lineage(first)));
  const [all, setAll] = useState(() => stepAt(result.deciding, first) === undefined);
  const split = useMemo(() => splitMessage(message), [message]);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => heading.current?.focus(), []);

  const choose = (position: string): void => {
    setChosen(position);
    setOpen((before) => new Set([...before, ...lineage(position)]));
    if (stepAt(result.deciding, position) === undefined) {
      setAll(true);
    }
  };
  const toggle = (position: string): void => {
    setOpen((before) => {
      const after = new Set(before);
      if (!after.delete(position)) {
        after.add(position);
      }
      return after;
    });
  };
  const { title, lead } = headline(result);
  const step = stepAt(result.all, chosen) ?? stepAt(result.deciding, chosen);
  const marked = step === undefined
    ? { parts: new Set<never>(), note: 'The trace doesn\'t hold this step.' }
    : highlight(step, { message: split, envelope, all: result.all });
  return (
    <>
      <div class="band result">
        <h1 ref={heading} tabIndex={-1}>{title}</h1>
        <p class="lead">{lead}</p>
        <Routes result={result} envelope={envelope} choose={choose} />
        <Dkim2 result={result} choose={choose} />
        {replayed !== undefined && <Replayed opened={replayed} />}
      </div>
      <div class="actions">
        <button type="button" class="quiet" onClick={edit}>Edit and check again</button>
        <SaveCase save={save} />
      </div>
      <main class="panes">
        <MessageView message={split} envelope={envelope} highlight={marked} />
        <StepsView
          result={result} all={all} chosen={chosen} open={open} setAll={setAll} choose={choose}
          toggle={toggle}
        />
      </main>
    </>
  );
}
