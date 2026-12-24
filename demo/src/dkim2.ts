// What the result screen says about DKIM2, from the result and the codes of the trace (DEM-012).

import { visible } from './message.ts';
import type { Dkim2, Result } from './model.ts';
import { childNumber, childrenOf, countOf, stepAt, textOf } from './trace.ts';
import type { Step } from './trace.ts';
import type { Station, Tone } from './routes.ts';

export interface Chain {
  /** One word or two for the state. */
  verdict: string;
  /** The sentence after it. */
  text: string;
  tone: Tone;
  /** One station for each signature, from the first signer. */
  stations: Station[];
  /** The step that the verdict stands for. */
  step: string | undefined;
}

/** The `dkim2.field` of the signature or the instance with the number `number`. */
export function dkim2Field(
  all: Step[], kind: 'signature' | 'message_instance', number: string | undefined,
): Step | undefined {
  return all.find((step) => step.code === 'dkim2.field' && step.params['kind'] === kind
    && number !== undefined && textOf(step, 'number') === number);
}

/** The value of the tag `name` in the field of `field`. */
export function tagOf(all: Step[], field: Step | undefined, name: string): string | undefined {
  if (field === undefined) {
    return undefined;
  }
  const tag = childrenOf(all, field.position)
    .find((step) => step.code === 'dkim2.tag' && textOf(step, 'name') === name);
  return textOf(tag, 'value');
}

/** What the recipes of the instance `number` say that its signer did to the message. */
function changesOf(all: Step[], number: string | undefined): string {
  const instance = all.find((step) => step.code === 'dkim2.instance'
    && number !== undefined && textOf(step, 'number') === number);
  const fields: string[] = [];
  let body = false;
  if (instance !== undefined) {
    for (const recipe of childrenOf(all, instance.position)) {
      if (recipe.code === 'dkim2.recipe') {
        const name = textOf(recipe, 'name');
        body ||= name === undefined;
        if (name !== undefined) {
          fields.push(visible(name));
        }
      }
    }
  }
  const changed = fields.length === 0
    ? [] : [`the ${fields.join(', ')} field${fields.length === 1 ? '' : 's'}`];
  if (body) {
    changed.push('the body');
  }
  return changed.length === 0 ? 'passed it on unchanged' : `changed ${changed.join(' and ')}`;
}

/** What went wrong at a signature, for each step that can say so by its number. */
const TROUBLE: { [code: string]: string } = {
  'dkim2.timestamp': 'too old, or dated in the future',
  'dkim2.domain_match': 'its domain doesn\'t fit its MAIL FROM',
  'dkim2.link': 'it doesn\'t follow the signature before it',
};

interface Signature {
  number: string;
  domain: string;
  /** The `m=` that the signature covers. */
  instance: string | undefined;
}

/** The signatures of the message, from the lowest `i=`. */
function signaturesOf(all: Step[]): Signature[] {
  const list: Signature[] = [];
  for (const step of all) {
    const number = textOf(step, 'number');
    if (step.code === 'dkim2.field' && step.params['kind'] === 'signature' && number !== undefined) {
      const domain = visible(tagOf(all, step, 'd') ?? 'an unknown domain');
      list.push({ number, domain, instance: tagOf(all, step, 'm') });
    }
  }
  return list.sort((left, right) => Number(left.number) - Number(right.number));
}

/** The station of a signature that verifies, with what its signer did to the message. */
function signerStation(all: Step[], signature: Signature, below: Signature | undefined): Station {
  const { number, domain, instance } = signature;
  const title = `Signed by ${domain}`;
  const numbered = (code: string, name: string): Step | undefined =>
    all.find((step) => step.code === code && textOf(step, name) === number);
  const trouble = all.find((step) => TROUBLE[step.code] !== undefined
    && textOf(step, 'number') === number && step.outcome === 'fail');
  if (trouble !== undefined) {
    return { tone: 'stop', title, detail: TROUBLE[trouble.code] ?? '', step: trouble.position };
  }
  const verified = numbered('dkim2.signature', 'number');
  const step = verified?.position;
  switch (verified?.outcome) {
    case undefined:
      return { tone: 'end', title, detail: 'this signature wasn\'t checked', step };
    case 'passed':
      break;
    case 'temperror':
      return { tone: 'wait', title, detail: 'DNS didn\'t answer for its key', step };
    default:
      return { tone: 'stop', title, detail: 'this signature doesn\'t verify', step };
  }
  // A null body recipe breaks the way back to the first signer, so its station can't look like
  // one of a pass (DK2-013).
  const hidden = numbered('dkim2.null_recipe', 'signature');
  if (hidden !== undefined) {
    return { tone: 'stop', title, detail: 'replaced the body for good', step: hidden.position };
  }
  if (below === undefined) {
    return { tone: 'go', title, detail: 'the first signer', step };
  }
  const detail = instance === below.instance ? 'passed it on unchanged' : changesOf(all, instance);
  return { tone: 'go', title, detail, step };
}

/** The version that decided the step with the code `code`, by the child that it names. */
function decidingChild(all: Step[], code: string, name: string): Step | undefined {
  const list = all.find((step) => step.code === code);
  const child = countOf(list, name);
  return list === undefined || child === undefined
    ? undefined : stepAt(all, `${list.position}.${child}`);
}

/** Puts the break of the chain where the hashes, the envelope or the From check found it. */
function markBreak(all: Step[], signatures: Signature[], stations: Station[]): void {
  const last = signatures.at(-1)?.domain ?? 'the last signer';
  const envelope = all.find((step) => step.code === 'dkim2.envelope' && step.outcome === 'fail');
  if (envelope !== undefined) {
    stations.push({
      tone: 'stop', title: 'This envelope differs', detail: `from the one that ${last} signed`,
      step: envelope.position,
    });
  }
  const instance = decidingChild(all, 'dkim2.hashes', 'instance');
  if (instance !== undefined) {
    const number = Number(textOf(instance, 'number'));
    const next = signatures.findIndex((each) => Number(each.instance) > number);
    const station = stations[next];
    if (station === undefined) {
      stations.push({
        tone: 'stop', title: 'This message differs', detail: `from the one that ${last} signed`,
        step: instance.position,
      });
    } else {
      station.tone = 'stop';
      station.detail = 'its changes don\'t lead back to the version before';
      station.step = instance.position;
    }
  }
  const version = decidingChild(all, 'dkim2.from', 'version');
  if (version !== undefined) {
    const number = childNumber(version.position);
    const station = stations[signatures.findIndex((each) => Number(each.instance) >= number)];
    if (station !== undefined && station.tone === 'go') {
      station.tone = version.outcome === 'temperror' ? 'wait' : 'stop';
      station.detail = 'its domain doesn\'t fit the From field';
      station.step = version.position;
    }
  }
}

function hops(result: Result): Station[] {
  const { all } = result;
  const signatures = signaturesOf(all);
  const stations = signatures.map((signature, place) =>
    signerStation(all, signature, signatures[place - 1]));
  if (result.dkim2?.state !== 'pass' && result.dkim2?.state !== 'localpass') {
    markBreak(all, signatures, stations);
  }
  return stations;
}

function failText(dkim2: Dkim2): string {
  switch (dkim2.reason) {
    case 'fields':
      return 'The DKIM2 fields break a rule.';
    case 'timestamps':
      return 'A signature is too old, or dated in the future.';
    case 'chain_of_custody':
      return 'The signatures don\'t form one unbroken line to this envelope.';
    case 'awaiting_signature':
      return 'The message still waits for the signature of the next system.';
    case 'keys':
      return dkim2.state === 'temperror'
        ? 'DNS didn\'t answer the question about a key.'
        : 'A key is missing, or its record can\'t be used.';
    case 'signatures':
      return 'A signature doesn\'t verify.';
    case 'hashes':
      return 'The message, or an earlier version of it, isn\'t the one that was signed.';
    case 'authentic_from':
      return 'The signer has no right to the domain in From.';
    case 'from_unchanged':
      return 'A system changed the body and kept the From field, whose author didn\'t write this body.';
    case 'limit':
      return `The check reached ${dkim2.limit ?? 'a limit'}.`;
    default:
      return 'A check failed.';
  }
}

export function chain(result: Result): Chain {
  const { dkim2 } = result;
  if (dkim2 === undefined) {
    return {
      verdict: 'not checked', text: 'It needs MAIL FROM and RCPT TO.', tone: 'end', stations: [],
      step: undefined,
    };
  }
  const step = stepAt(result.all, dkim2.reasonStep)?.position ?? dkim2.position;
  switch (dkim2.state) {
    case 'none':
      return {
        verdict: 'none', text: 'The message has no DKIM2 fields.', tone: 'end', stations: [], step,
      };
    case 'pass':
      return {
        verdict: 'passes',
        text: 'Each signature verifies, and the changes between them lead back to what the first signer sent.',
        tone: 'go', stations: hops(result), step,
      };
    case 'localpass': {
      const domains = [...new Set(dkim2.nullRecipeDomains.map(visible))];
      const names = domains.join(' and ');
      const replaced = domains.length === 1 ? 'replaced the body and says' : 'replaced the body and say';
      return {
        verdict: 'gives localpass, which isn\'t a pass',
        text: `${names} ${replaced} that nobody can rebuild the earlier one. The author of From may never have seen this text, so refuse the message unless you trust ${domains.length === 1 ? names : `each of ${names}`}.`,
        tone: 'stop', stations: hops(result), step,
      };
    }
    case 'temperror':
      return {
        verdict: 'can\'t decide yet', text: failText(dkim2), tone: 'wait', stations: hops(result), step,
      };
    default:
      return { verdict: 'fails', text: failText(dkim2), tone: 'stop', stations: hops(result), step };
  }
}
