// The paths to the domain in From, and what DKIM2 says.

import { Fragment } from 'preact';
import { chain } from './dkim2.ts';
import { Cross, Question } from './icons.tsx';
import { visible } from './message.ts';
import type { Dmarc, Envelope, Result } from './model.ts';
import { routes } from './routes.ts';
import type { Station } from './routes.ts';
import { stepAt } from './trace.ts';

interface Props {
  result: Result;
  envelope: Envelope;
  choose: (step: string) => void;
}

function Bar({ tone }: { tone: Station['tone'] }) {
  if (tone === 'go') {
    return <span class="bar" aria-hidden="true"><span class="line whole" /></span>;
  }
  return (
    <span class="bar" aria-hidden="true">
      {tone !== 'end' && <span class="line part" />}
      {tone === 'stop' && <span class="mark stop"><Cross size={22} /></span>}
      {tone === 'wait' && <span class="mark wait"><Question size={22} /></span>}
      <span class="gap" />
    </span>
  );
}

function StationButton({ station, choose }: { station: Station } & Pick<Props, 'choose'>) {
  const { tone, title, detail, step } = station;
  const words = (
    <>
      <Bar tone={tone} />
      <span class="words">
        <span class={`title tone-${tone}`}>{title}</span>
        <span class="detail">{detail}</span>
      </span>
    </>
  );
  return step === undefined
    ? <div class="station">{words}</div>
    : <button type="button" class="station" onClick={() => choose(step)}>{words}</button>;
}

/** The domain in From, or why the message has no single one. */
function authorText({ authorDomain, threat }: Dmarc): string {
  if (authorDomain !== undefined) {
    return visible(authorDomain);
  }
  if (threat === undefined) {
    return 'None';
  }
  return threat.severalFromFields || threat.severalDomains ? 'More than one' : 'Not usable';
}

export function Routes({ result, envelope, choose }: Props) {
  const list = routes(result, envelope);
  const reached = list.some((route) => route.arrives);
  const target = stepAt(result.all, '5.1')?.position ?? result.dmarc.position;
  const compared = result.dmarc.outcome === 'pass' || result.dmarc.outcome === 'fail';
  return (
    <div class="routes">
      <div class="paths">
        {list.map((route, index) => (
          <Fragment key={index}>
            <h2 class="name">
              {route.name}
              {route.count !== undefined && <small>{route.count}</small>}
            </h2>
            <div class={route.arrives ? 'stations arrives' : 'stations'}>
              {route.stations.map((station, place) => (
                <StationButton key={place} station={station} choose={choose} />
              ))}
              {[0, 1, 2].slice(route.stations.length).map((place) => (
                <span key={place} class="station rest"><Bar tone="end" /></span>
              ))}
            </div>
          </Fragment>
        ))}
      </div>
      <button
        type="button" class={reached ? 'target reached' : 'target'} onClick={() => choose(target)}
      >
        <span>Domain in From</span>
        <strong>{authorText(result.dmarc)}</strong>
        <span>{reached ? 'Reached' : compared ? 'Not reached' : 'Not compared'}</span>
      </button>
    </div>
  );
}

export function Dkim2({ result, choose }: Omit<Props, 'envelope'>) {
  const { verdict, text, tone, stations, step } = chain(result);
  if (stations.length === 0 && tone === 'end') {
    return <p class="dkim2-line">DKIM2: {verdict}. {text}</p>;
  }
  return (
    <div class="dkim2">
      <h2 class="name">DKIM2</h2>
      <div class="hops">
        {stations.map((station, place) => (
          <StationButton key={place} station={station} choose={choose} />
        ))}
      </div>
      <p class="dkim2-text">
        <button type="button" class={`verdict tone-${tone}`} onClick={() => choose(step ?? '4')}>
          DKIM2 {verdict}.
        </button>
        {' '}{text}
      </p>
    </div>
  );
}
