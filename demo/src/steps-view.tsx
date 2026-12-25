// The steps of the trace as a tree (DEM-001, DEM-013).

import { readCite } from './cite.ts';
import { Chevron, Cross, Question, Tick } from './icons.tsx';
import type { Result } from './model.ts';
import { childrenOf, depthOf, isWithin, parentOf, stepAt } from './trace.ts';
import type { Step } from './trace.ts';

const NAMES: { [position: string]: string } = {
  2: 'SPF', 3: 'DKIM', 4: 'DKIM2', 5: 'DMARC', 8: 'Header section',
};
const GOOD = new Set([
  'pass', 'passed', 'match', 'matched', 'success', 'verified', 'aligned', 'aligned_pass',
  'authentic', 'holds',
]);
const BAD = new Set([
  'fail', 'failed', 'permfail', 'permerror', 'softfail', 'mismatch', 'no_aligned_pass',
  'not_aligned', 'no_key', 'revoked', 'malformed', 'threat', 'from_threat', 'localpass', 'exceeds',
]);
const WAIT = new Set([
  'temperror', 'tempfail', 'temporary_failure', 'unknown', 'awaiting', 'unfinished', 'could_align',
]);

interface Props {
  result: Result;
  all: boolean;
  chosen: string;
  open: ReadonlySet<string>;
  setAll: (all: boolean) => void;
  choose: (step: string) => void;
  toggle: (step: string) => void;
}

/** The outcome at the end of the row of `step`. The top steps show the result of their check. */
function outcomeOf(step: Step, result: Result): string {
  switch (step.position) {
    case '3':
      switch (result.dkim.length) {
        case 0:
          return result.dkimStopped ? 'permerror' : 'none';
        case 1:
          return result.dkim[0]?.outcome ?? '';
        default: {
          const passed = result.dkim.filter((each) => each.outcome === 'success').length;
          return `${passed} of ${result.dkim.length} pass`;
        }
      }
    case '4':
      return result.dkim2?.state ?? '';
    case '5':
      return result.dmarc.outcome;
    default:
      return step.outcome ?? '';
  }
}

function Outcome({ word, code }: { word: string; code: string }) {
  const text = word === 'localpass' ? 'localpass, not a pass' : word.replaceAll('_', ' ');
  if (code === 'spf.term') {
    // A term that matches can be `-all`, so a match isn't good or bad by itself.
    return <span class="outcome">{text}</span>;
  }
  if (BAD.has(word)) {
    return <span class="outcome bad"><Cross size={12} />{text}</span>;
  }
  if (GOOD.has(word)) {
    return <span class="outcome good"><Tick />{text}</span>;
  }
  if (WAIT.has(word)) {
    return <span class="outcome wait"><Question size={12} />{text}</span>;
  }
  return <span class="outcome">{text}</span>;
}

function Detail({ step, hints }: { step: Step; hints: Step[] }) {
  return (
    <div class="detail">
      {NAMES[step.position] !== undefined && <p>{step.text}</p>}
      {hints.map((hint) => (
        <p key={hint.position}><strong>Possible cause, not proven:</strong> {hint.text}</p>
      ))}
      <div class="cites">
        {step.cites.map(readCite).map(({ label, url }) => (
          <a key={label} href={url} target="_blank" rel="noreferrer">{label}</a>
        ))}
        <span class="code">{step.code}</span>
        <button
          type="button" class="to-message"
          onClick={() => document.getElementById('message-heading')?.scrollIntoView()}
        >
          See it in the message
        </button>
      </div>
    </div>
  );
}

export function StepsView({ result, all, chosen, open, setAll, choose, toggle }: Props) {
  const steps = all ? result.all : result.deciding;
  const root = stepAt(result.all, '');
  const count = root?.params['events'] ?? result.all.length - 1;
  const rows = steps.filter((step) => step.kind !== 'hint' && step.position !== '');
  const positions = new Set(rows.map((step) => step.position));
  // A caution can come without the step above it, so only the steps in the list can hide it.
  const isVisible = (step: Step): boolean => {
    for (let above = parentOf(step.position); above !== ''; above = parentOf(above)) {
      if (positions.has(above) && !open.has(above)) {
        return false;
      }
    }
    return true;
  };
  const isParent = (step: Step): boolean => rows.some((other) =>
    other.position !== step.position && isWithin(other.position, step.position));
  return (
    <section class="steps" aria-labelledby="steps-heading">
      <div class="steps-head">
        <h2 id="steps-heading">Steps</h2>
        <div class="switch" role="group" aria-label="Which steps to show">
          <button type="button" aria-pressed={!all} onClick={() => setAll(false)}>Deciding steps</button>
          <button type="button" aria-pressed={all} onClick={() => setAll(true)}>
            All {String(count)} steps
          </button>
        </div>
      </div>
      <p class="note">Choose a step to see the rule behind it and the part of the message it read.</p>
      {root?.params['cut_short'] === true && (
        <p class="warning">The trace reached its size limit, so steps are missing from this list.</p>
      )}
      <ul class="tree">
        {rows.filter(isVisible).map((step) => {
          const parent = isParent(step);
          const isOpen = open.has(step.position);
          const isChosen = step.position === chosen;
          const hints = childrenOf(result.all, step.position).filter((each) => each.kind === 'hint');
          return (
            <li
              key={step.position} id={`step-${step.position}`}
              class={isChosen ? 'step chosen' : 'step'} data-depth={Math.min(depthOf(step.position), 7)}
            >
              <button
                type="button" class="step-row" aria-current={isChosen ? 'true' : undefined}
                aria-expanded={parent ? isOpen : undefined}
                onClick={() => (isChosen && parent ? toggle(step.position) : choose(step.position))}
              >
                {parent ? <Chevron /> : <span />}
                <span class="step-text">
                  {step.kind === 'caution' && <strong>Caution: </strong>}
                  {NAMES[step.position] ?? step.text}
                </span>
                <Outcome word={outcomeOf(step, result)} code={step.code} />
              </button>
              {isChosen && <Detail step={step} hints={hints} />}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
