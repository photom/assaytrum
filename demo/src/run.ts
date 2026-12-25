// Runs a check in WebAssembly and copies its report into plain data.

import { CheckFailure, CheckInput, checkMessage } from './wasm/assaytrum_wasm.js';
import type { CheckReport, SuffixList } from './wasm/assaytrum_wasm.js';
import type { Envelope, Result } from './model.ts';
import { readStep } from './trace.ts';

export interface Request {
  message: Uint8Array;
  envelope: Envelope;
  /** DNS records, one per line (DNS-010). */
  records: string;
  /** The DNS answers of a case, which take the place of the records (DNS-004). */
  snapshot: Uint8Array | undefined;
  /** The verification time, in seconds since 1970. */
  time: number;
  timeChecks: boolean;
  /** Whether DMARC follows RFC 7489 in place of RFC 9989 (DMC-001). */
  rfc7489: boolean;
  /** The public suffixes of a check by RFC 7489 without a case (DMC-010). */
  suffixes?: SuffixList;
}

/** Why a check gave no result, as the bindings report it. */
export interface Failure {
  code: string;
  text: string;
  line: number | undefined;
}

export type Outcome = { result: Result } | { failure: Failure };

/** The addresses in `text`, which commas outside quotes separate. A quote without its partner stays
 * in the address, and the library names the fault. */
export function splitAddresses(text: string): string[] {
  const parts = text.match(/(?:"(?:\\.|[^"\\])*"|[^,])+/g) ?? [];
  return parts.map((part) => part.trim()).filter((part) => part !== '');
}

/** What the bindings need besides the message. The caller frees it. */
export function inputOf(request: Request): CheckInput {
  const { envelope } = request;
  const input = new CheckInput(BigInt(request.time));
  input.client_ip = envelope.clientIp.trim() || undefined;
  input.helo = envelope.helo.trim() || undefined;
  input.mail_from = envelope.mailFrom.trim() || undefined;
  input.rcpt_to = splitAddresses(envelope.rcptTo);
  input.records = request.records;
  input.snapshot = request.snapshot;
  input.time_checks = request.timeChecks;
  input.rfc7489 = request.rfc7489;
  if (request.suffixes !== undefined) {
    input.useSuffixList(request.suffixes);
  }
  return input;
}

/** The failure that the bindings threw. Any other error goes on, since it is a fault of the page. */
export function failureFrom(error: unknown): { failure: Failure } {
  if (error instanceof CheckFailure) {
    return { failure: { code: error.code, text: error.text, line: error.line } };
  }
  throw error;
}

export function runCheck(request: Request): Outcome {
  const input = inputOf(request);
  try {
    return { result: takeResult(checkMessage(request.message, input)) };
  } catch (error) {
    return failureFrom(error);
  } finally {
    input.free();
  }
}

/** Copies `report` and frees it. */
export function takeResult(report: CheckReport): Result {
  const result = fromReport(report);
  report.free();
  return result;
}

function fromReport(report: CheckReport): Result {
  const { spf, dkim2, dmarc, all_steps: steps } = report;
  if (dmarc === undefined) {
    throw new Error('The check gave no DMARC result.');
  }
  return {
    spf: spf && {
      domain: spf.domain, outcome: spf.outcome, reason: spf.reason, reasonStep: spf.reason_step,
      position: spf.position,
    },
    dkim: report.dkim.map((each) => ({
      domain: each.domain, selector: each.selector, outcome: each.outcome, reason: each.reason,
      reasonStep: each.reason_step, limit: each.limit, position: each.position,
    })),
    dkimStopped: report.dkim_stopped,
    dkim2: dkim2 && {
      state: dkim2.state, reason: dkim2.reason, reasonStep: dkim2.reason_step, limit: dkim2.limit,
      nullRecipeDomains: dkim2.null_recipe_domains, position: dkim2.position,
    },
    dmarc: {
      authorDomain: dmarc.author_domain, outcome: dmarc.outcome, reason: dmarc.reason,
      reasonName: dmarc.reason_name, reasonResult: dmarc.reason_result, limit: dmarc.limit,
      threat: dmarc.threat && {
        severalDomains: dmarc.threat.several_domains,
        severalFromFields: dmarc.threat.several_from_fields,
        domainLiteral: dmarc.threat.domain_literal,
        noLookupForm: dmarc.threat.no_lookup_form,
        fromUnparsable: dmarc.threat.from_unparsable,
        headerLimit: dmarc.threat.header_limit,
      },
      policyTag: dmarc.policy_tag, policy: dmarc.policy, testMode: dmarc.test_mode,
      restsOnTestingKeys: dmarc.rests_on_testing_keys,
      alignments: dmarc.alignments.map((each) => ({
        identifier: each.identifier, domain: each.domain, status: each.status,
      })),
      position: dmarc.position,
    },
    deciding: report.deciding_steps.map((step) => readStep(step.event, step.text)),
    all: steps.map((step) => readStep(step.event, step.text)),
    events: steps.map((step) => step.event),
  };
}
