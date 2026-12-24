// The paths from SPF and from each DKIM signature to the domain in From (DEM-012).

import { hasSkipped } from './disclosure.ts';
import { visible } from './message.ts';
import type { Alignment, Dkim, Dmarc, Envelope, Result, Spf } from './model.ts';
import { stepAt, textOf } from './trace.ts';
import type { Step } from './trace.ts';

/** How a path goes on after a station: it goes on, it stops, it waits for DNS, or it ends without
 * a failure, because nobody compares the domains. */
export type Tone = 'go' | 'stop' | 'wait' | 'end';

export interface Station {
  tone: Tone;
  title: string;
  detail: string;
  /** The step that the station stands for. */
  step: string | undefined;
}

export interface Route {
  name: string;
  /** Which of several signatures the path belongs to. */
  count: string | undefined;
  stations: Station[];
  /** Whether the path reaches the domain in From. */
  arrives: boolean;
}

function route(name: string, count: string | undefined, stations: Station[]): Route {
  const arrives = stations.length === 3 && stations.every((station) => station.tone === 'go');
  return { name, count, stations, arrives };
}

/** The step in which DMARC compared the domain of `position` with the domain in From. */
export function identifierStep(steps: Step[], position: string): string | undefined {
  return steps.find((step) => {
    const result = step.params['result'];
    return step.code === 'dmarc.identifier' && Array.isArray(result)
      && result.join('.') === position;
  })?.position;
}

function alignmentStation(
  name: string, domain: string, position: string, dmarc: Dmarc, all: Step[],
): Station {
  const step = identifierStep(all, position) ?? dmarc.position;
  const alignment: Alignment | undefined =
    dmarc.alignments.find((each) => each.identifier === position);
  const author = visible(dmarc.authorDomain ?? '');
  switch (alignment?.status) {
    case 'aligned':
      return domain.toLowerCase() === author.toLowerCase()
        ? { tone: 'go', title: `${name} proves ${author}`, detail: 'the same domain as in From', step }
        : {
          tone: 'go', title: `${domain} fits ${author}`,
          detail: 'both have one organizational domain', step,
        };
    case 'not_aligned':
      return {
        tone: 'stop', title: `${domain} isn't ${author}`, detail: `${name} proves a different domain`,
        step,
      };
    case undefined:
      return {
        tone: 'end', title: `${name} proves ${domain}`,
        detail: 'DMARC didn\'t compare it with From', step,
      };
    default:
      return dmarc.limit === undefined
        ? { tone: 'wait', title: 'The domains can\'t be compared', detail: 'DNS didn\'t answer', step }
        : {
          tone: 'stop', title: 'The domains can\'t be compared',
          detail: `the check reached ${dmarc.limit}`, step,
        };
  }
}

function spfStation(spf: Spf, all: Step[]): Station {
  const domain = visible(spf.domain);
  const step = spf.reasonStep ?? spf.position;
  switch (spf.outcome) {
    case 'pass':
      return { tone: 'go', title: 'SPF passes', detail: `${domain} allows this address`, step };
    case 'fail':
      return { tone: 'stop', title: 'SPF fails', detail: `${domain} doesn't allow this address`, step };
    case 'softfail':
      return {
        tone: 'stop', title: 'SPF softfails', detail: `${domain} probably doesn't allow this address`,
        step,
      };
    case 'neutral':
      return {
        tone: 'stop', title: 'SPF is neutral',
        detail: `${domain} doesn't say if it allows this address`, step,
      };
    case 'none':
      return spf.reason === 'no_valid_domain'
        ? { tone: 'stop', title: 'No domain to check', detail: `${domain} isn't a full domain name`, step }
        : { tone: 'stop', title: 'No SPF record', detail: `${domain} publishes none`, step };
    case 'temperror':
      return hasSkipped(all, spf.position)
        ? { tone: 'wait', title: 'SPF not completed', detail: 'because a lookup was skipped', step }
        : {
          tone: 'wait', title: 'DNS didn\'t answer', detail: `so SPF for ${domain} is unknown`, step,
        };
    case 'permerror':
      return {
        tone: 'stop', title: 'The SPF record can\'t be used', detail: spfErrorText(spf, domain), step,
      };
  }
}

function spfErrorText(spf: Spf, domain: string): string {
  switch (spf.reason) {
    case 'several_records':
      return `${domain} publishes several records`;
    case 'syntax':
      return `the record of ${domain} breaks the syntax`;
    case 'lookup_limit':
      return `the record of ${domain} needs more than 10 lookups`;
    case 'void_lookup_limit':
      return 'too many of its lookups found nothing';
    case 'mx_limit':
      return 'a name in it has more than 10 mail servers';
    case 'nested':
      return 'a record that it points to can\'t be used';
    default:
      return 'it needs more work than this check allows';
  }
}

function spfRoute(result: Result, envelope: Envelope): Route {
  const { spf, dmarc, all } = result;
  if (spf === undefined) {
    return route('SPF', undefined, [{
      tone: 'end', title: 'SPF not checked',
      detail: 'it needs the client IP address, HELO and MAIL FROM', step: undefined,
    }]);
  }
  const isNull = envelope.mailFrom.trim() === '<>';
  const stations: Station[] = [{
    tone: 'go',
    title: `Sent from ${visible(envelope.clientIp)}`,
    detail: isNull
      ? `by ${visible(envelope.helo)}, with an empty MAIL FROM`
      : `for ${visible(envelope.mailFrom)}`,
    step: spf.position,
  }, spfStation(spf, all)];
  if (spf.outcome === 'pass') {
    stations.push(alignmentStation('SPF', visible(spf.domain), spf.position, dmarc, all));
  }
  return route('SPF', undefined, stations);
}

/** What is wrong with a DKIM-Signature field, from the code of the step that decided. */
function fieldText(step: Step | undefined): string {
  switch (step?.code) {
    case 'dkim.expiration':
      return 'it has expired';
    case 'dkim.timestamp':
      return 'it is dated in the future';
    case 'dkim.tags':
      return 'its tags can\'t be read';
    default:
      break;
  }
  switch (textOf(step, 'check')) {
    case 'missing_tag':
      return 'a required tag is missing';
    case 'version':
      return 'its version isn\'t 1';
    case 'algorithm':
      return 'its algorithm isn\'t supported';
    case 'canonicalization':
      return 'its canonicalization is unknown';
    case 'domain_mismatch':
      return 'i= lies outside d=';
    case 'from_not_signed':
      return 'it doesn\'t cover the From field';
    case 'time_order':
      return 'it expires before it was made';
    case 'name':
      return 'd= or s= isn\'t a name that DNS can have';
    default:
      return 'the field breaks a rule';
  }
}

/** What is wrong with a key record, from the code of the step that decided. */
function keyText(step: Step | undefined): string {
  switch (textOf(step, 'reason')) {
    case 'revoked':
      return 'its owner revoked it';
    case 'key_size':
      return 'it is too short';
    case 'syntax':
      return 'its record breaks the syntax';
    case 'key_algorithm':
    case 'hash_algorithm':
      return 'it is for another algorithm';
    case 'domain_mismatch':
      return 'it doesn\'t allow i= below d=';
    default:
      return 'its record breaks a rule';
  }
}

function dkimStations(signature: Dkim, dmarc: Dmarc, all: Step[]): Station[] {
  const domain = visible(signature.domain ?? '');
  const selector = visible(signature.selector ?? '');
  const reason = stepAt(all, signature.reasonStep);
  const step = reason?.position ?? signature.position;
  const key = `${signature.position}.5`;
  const at = `at ${selector}._domainkey.${domain}`;
  const signed: Station = signature.domain === undefined
    ? { tone: 'go', title: 'A signature', detail: 'without a readable d= tag', step: signature.position }
    : {
      tone: 'go', title: `Signed by ${domain}`, detail: `with the selector ${selector}`,
      step: signature.position,
    };
  switch (signature.reason) {
    case 'field':
      return [signed, {
        tone: 'stop', title: 'The signature can\'t be used', detail: fieldText(reason), step,
      }];
    case 'key':
      return [signed, reason?.code === 'dkim.key'
        ? { tone: 'stop', title: 'No key found', detail: at, step }
        : { tone: 'stop', title: 'The key can\'t be used', detail: keyText(reason), step }];
    case 'key_temporary_failure':
      return [signed, { tone: 'wait', title: 'DNS didn\'t answer', detail: at, step: key }];
    case 'limit':
    case 'other':
      return [signed, {
        tone: 'stop', title: 'The signature wasn\'t checked',
        detail: `the check reached ${signature.limit ?? 'a limit'}`, step,
      }];
    default:
      break;
  }
  const found: Station = { tone: 'go', title: 'Key found', detail: at, step: key };
  switch (signature.reason) {
    case 'body_hash':
      return [signed, found, {
        tone: 'stop', title: 'Body doesn\'t match', detail: 'the signature covers another body', step,
      }];
    case 'signature':
      return [signed, found, {
        tone: 'stop', title: 'Header doesn\'t match',
        detail: 'a signed field or the key changed', step,
      }];
    default:
      return [signed, found, alignmentStation('DKIM', domain, signature.position, dmarc, all)];
  }
}

/** The paths of a result: SPF, then the signatures from the top of the message. */
export function routes(result: Result, envelope: Envelope): Route[] {
  const list = [spfRoute(result, envelope)];
  if (result.dkim.length === 0) {
    list.push(route('DKIM', undefined, [result.dkimStopped
      ? {
        tone: 'stop', title: 'DKIM not checked', detail: 'the header section is too large',
        step: '3',
      }
      : {
        tone: 'stop', title: 'No DKIM signature', detail: 'the message has no DKIM-Signature field',
        step: '3',
      }]));
  }
  for (const [index, signature] of result.dkim.entries()) {
    const count = result.dkim.length > 1 ? `${index + 1} of ${result.dkim.length}` : undefined;
    list.push(route('DKIM', count, dkimStations(signature, result.dmarc, result.all)));
  }
  return list;
}

/** The step that explains the result best: where the path that came closest stopped, or where the
 * domains met. It is a deciding step when one fits. */
export function firstChoice(result: Result, envelope: Envelope): string {
  const { dmarc } = result;
  if (dmarc.outcome === 'pass' || dmarc.outcome === 'fail') {
    const wanted = dmarc.outcome === 'pass';
    let best: string | undefined;
    let most = 0;
    for (const { arrives, stations } of routes(result, envelope)) {
      const step = stations.at(-1)?.step;
      const isDeciding = stepAt(result.deciding, step) !== undefined;
      // A signature says more than SPF about what happened to the message, so it wins a tie.
      const rank = stations.length + (isDeciding ? 1 : 0);
      if (arrives === wanted && step !== undefined && rank >= most) {
        best = step;
        most = rank;
      }
    }
    if (best !== undefined) {
      return best;
    }
  }
  return dmarc.position;
}
