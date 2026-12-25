// The result of a check as plain data, which the parts of the result screen share.

import type {
  AlignmentWord, Dkim2ReasonWord, Dkim2StateWord, DkimOutcomeWord, DkimReasonWord,
  DmarcOutcomeWord, DmarcReasonWord, SpfOutcomeWord, SpfReasonWord,
} from './wasm/assaytrum_wasm.js';
import type { Step } from './trace.ts';

export interface Spf {
  domain: string;
  outcome: SpfOutcomeWord;
  reason: SpfReasonWord;
  reasonStep: string | undefined;
  position: string;
}

export interface Dkim {
  domain: string | undefined;
  selector: string | undefined;
  outcome: DkimOutcomeWord;
  reason: DkimReasonWord;
  reasonStep: string | undefined;
  limit: string | undefined;
  position: string;
}

export interface Dkim2 {
  state: Dkim2StateWord;
  reason: Dkim2ReasonWord;
  reasonStep: string | undefined;
  limit: string | undefined;
  nullRecipeDomains: string[];
  position: string;
}

export interface FromThreat {
  severalDomains: boolean;
  severalFromFields: boolean;
  domainLiteral: boolean;
  noLookupForm: boolean;
  fromUnparsable: boolean;
  headerLimit: boolean;
}

export interface Alignment {
  identifier: string;
  domain: string;
  status: AlignmentWord;
}

export interface Dmarc {
  authorDomain: string | undefined;
  outcome: DmarcOutcomeWord;
  reason: DmarcReasonWord;
  reasonName: string | undefined;
  /** The position of the SPF result or the signature that has to finish first (DMC-013). */
  reasonResult: string | undefined;
  limit: string | undefined;
  threat: FromThreat | undefined;
  policyTag: string | undefined;
  policy: string | undefined;
  testMode: boolean;
  restsOnTestingKeys: boolean;
  alignments: Alignment[];
  position: string;
}

export interface Result {
  spf: Spf | undefined;
  dkim: Dkim[];
  dkimStopped: boolean;
  dkim2: Dkim2 | undefined;
  dmarc: Dmarc;
  /** The steps of the summary level (TRC-004). */
  deciding: Step[];
  /** The steps of the full level (TRC-004). */
  all: Step[];
  /** The events of the full level as the trace writes them, from which a case takes its DNS answers
   * (TRC-008). */
  events: string[];
}

/** The envelope as the user typed it. An empty text means that the user gave none. */
export interface Envelope {
  clientIp: string;
  helo: string;
  mailFrom: string;
  rcptTo: string;
}
