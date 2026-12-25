// The sentence at the top of the result screen, made from the results alone (DEM-012).

import { hasSkipped } from './disclosure.ts';
import { visible } from './message.ts';
import type { Dmarc, FromThreat, Result } from './model.ts';

export interface Headline {
  title: string;
  lead: string;
}

/** The mechanisms that prove the domain in From. */
function provenBy(result: Result): string[] {
  const names: string[] = [];
  for (const { identifier, status } of result.dmarc.alignments) {
    const isSpf = identifier === result.spf?.position;
    const passes = isSpf
      ? result.spf?.outcome === 'pass'
      : result.dkim.some((each) => each.position === identifier && each.outcome === 'success');
    const name = isSpf ? 'SPF' : 'DKIM';
    if (status === 'aligned' && passes && !names.includes(name)) {
      names.push(name);
    }
  }
  return names;
}

/** What the policy asks a receiver to do with a message that fails (RFC 9989 §4.7). */
export function policyText(dmarc: Dmarc, domain: string): string {
  const { policyTag, testMode } = dmarc;
  const policy = dmarc.policy?.toLowerCase();
  let request: string;
  if (policy === 'reject') {
    request = `${domain} asks receivers to reject such mail`;
  } else if (policy === 'quarantine') {
    request = `${domain} asks receivers to treat such mail as suspicious`;
  } else if (policy === 'none' && policyTag !== undefined) {
    request = `${domain} asks receivers for nothing special`;
  } else {
    request = `${domain} publishes no usable policy, so receivers get no request`;
  }
  return testMode ? `${request}, but is still testing that policy` : request;
}

/** Why DMARC can't decide yet. */
function openText({ dmarc, spf, all }: Result, domain: string): Headline {
  const position = dmarc.reasonResult;
  switch (dmarc.reason) {
    case 'suffix_unavailable':
      return {
        title: 'DMARC can\'t decide yet: a public suffix is unknown',
        lead: `The check doesn't know where the organizational domain of ${visible(dmarc.reasonName ?? domain)} starts.`,
      };
    case 'unfinished_result':
      return position !== undefined && hasSkipped(all, position)
        ? {
          title: 'DMARC can\'t decide yet: a lookup was skipped',
          lead: `SPF needs that lookup and could still prove that this is from ${domain}. Check the message again and send the lookup.`,
        }
        : {
          title: 'DMARC can\'t decide yet: DNS didn\'t answer',
          lead: `${position === spf?.position ? 'SPF' : 'A DKIM signature'} could still prove that this is from ${domain}, so check the message again later. Until then, nothing proves it.`,
        };
    default:
      return {
        title: 'DMARC can\'t decide yet: DNS didn\'t answer',
        lead: `The question about ${visible(dmarc.reasonName ?? domain)} got no answer. That says nothing about the message, so check it again later.`,
      };
  }
}

/** Why neither SPF nor DKIM reaches the domain in From. */
function stopText(result: Result, policy: string): string {
  const spf = result.spf === undefined ? 'SPF wasn\'t checked' : 'SPF stops short';
  if (result.dkimStopped) {
    return `${spf} and the header section is too large for DKIM. ${policy}`;
  }
  if (result.dkim.length === 0) {
    return `${spf} and the message has no DKIM signature. ${policy}`;
  }
  if (result.spf === undefined) {
    return `${spf} and DKIM stops short. ${policy}`;
  }
  return `Both stop short, and ${policy}`;
}

function threatText(threat: FromThreat | undefined): string {
  if (threat?.headerLimit === true) {
    return 'The header section is larger than this check reads, so another From field could follow.';
  }
  if (threat?.severalFromFields === true) {
    return 'The message has several From fields, and mail programs don\'t agree on which one to show.';
  }
  if (threat?.severalDomains === true) {
    return 'The From field names more than one domain, so there is no single domain to check.';
  }
  if (threat?.fromUnparsable === true) {
    return 'The From field breaks the rules for addresses, so programs can read different senders in it.';
  }
  if (threat?.domainLiteral === true) {
    return 'The From field holds an IP address in place of a domain.';
  }
  return 'The From field holds a domain that DNS can\'t have.';
}

export function headline(result: Result): Headline {
  const { dmarc } = result;
  const domain = visible(dmarc.authorDomain ?? 'the domain in From');
  switch (dmarc.outcome) {
    case 'pass': {
      const names = provenBy(result);
      const proof = names.length === 2
        ? 'SPF and DKIM both lead back to the domain in From.'
        : `${names[0] ?? 'SPF or DKIM'} leads back to the domain in From, and DMARC needs only one.`;
      const rest = dmarc.restsOnTestingKeys
        ? 'But the DKIM key is marked as a test, so its owner may not mean it yet.'
        : 'That proves the domain. It says nothing about whether the mail is wanted.';
      return { title: `DMARC passes: this is from ${domain}`, lead: `${proof} ${rest}` };
    }
    case 'fail': {
      const policy = policyText(dmarc, domain);
      if (result.dkim2?.state === 'pass') {
        return {
          title: `DMARC fails, but DKIM2 leads back to ${domain}`,
          lead: `SPF and DKIM don't reach the domain in From, and DMARC doesn't count DKIM2, so the policy applies: ${policy}.`,
        };
      }
      return {
        title: `DMARC fails: nothing proves this is from ${domain}`,
        lead: `SPF or DKIM has to lead back to the domain in From. ${stopText(result, policy)}.`,
      };
    }
    case 'none':
      return {
        title: `No DMARC record: ${domain} publishes no policy`,
        lead: 'DMARC has nothing to apply. SPF and DKIM can still show who sent the message.',
      };
    case 'temperror':
      return openText(result, domain);
    case 'permerror':
      return {
        title: 'DMARC stops: the check reached a limit',
        lead: `The message and its DNS records need more work than this check does. The limit is ${dmarc.limit ?? 'unknown'}.`,
      };
    case 'threat':
      return {
        title: 'DMARC can\'t be used: the From field isn\'t safe to read',
        lead: `${threatText(dmarc.threat)} Such mail can be an attack.`,
      };
    case 'not_applied':
      return notApplied(dmarc, domain);
  }
}

function notApplied(dmarc: Dmarc, domain: string): Headline {
  switch (dmarc.reason) {
    case 'no_from':
      return {
        title: 'DMARC doesn\'t apply: the message has no From field',
        lead: 'DMARC protects the domain in From, so there is nothing to protect here.',
      };
    case 'no_mailbox':
      return {
        title: 'DMARC doesn\'t apply: From names no address',
        lead: 'DMARC protects the domain in From, and this From field has none.',
      };
    case 'domain_literal':
      return {
        title: 'DMARC doesn\'t apply: From has no domain name',
        lead: 'The From field holds an IP address, and a DMARC record belongs to a domain name.',
      };
    case 'several_records':
      return {
        title: `DMARC doesn't apply: ${domain} publishes several records`,
        lead: 'With more than one DMARC record at a name, a receiver uses none of them.',
      };
    default:
      return {
        title: `DMARC doesn't apply: the record of ${domain} has no valid policy`,
        lead: 'The record is there, but it doesn\'t say what to do with mail that fails.',
      };
  }
}
