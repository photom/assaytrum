// The steps of a trace. docs/reference/trace-format.md describes the events.

/** A value of an event. A data value holds its text, or its octets in base64url. */
export type Value = number | string | boolean | null | Value[] | { [member: string]: Value };

export interface Step {
  /** The position in the tree, such as `3.1.7`. The root has an empty one. */
  position: string;
  kind: 'fact' | 'caution' | 'hint';
  code: string;
  outcome: string | undefined;
  params: { [name: string]: Value };
  cites: string[];
  /** The event in English. Only the list of steps shows it, and no code reads it (DEM-012). */
  text: string;
}

interface Event {
  pos: number[];
  kind: Step['kind'];
  code: string;
  outcome?: string;
  params?: { [name: string]: Value };
  cite?: string[];
}

export function readStep(event: string, text: string): Step {
  const { pos, kind, code, outcome, params, cite } = JSON.parse(event) as Event;
  return {
    position: pos.join('.'), kind, code, outcome, params: params ?? {}, cites: cite ?? [], text,
  };
}

/** Whether `position` is `ancestor` or lies below it. */
export function isWithin(position: string, ancestor: string): boolean {
  return position === ancestor || ancestor === '' || position.startsWith(`${ancestor}.`);
}

/** The position above `position`, or an empty text for a child of the root. */
export function parentOf(position: string): string {
  return position.slice(0, Math.max(0, position.lastIndexOf('.')));
}

export function depthOf(position: string): number {
  return position === '' ? 0 : position.split('.').length;
}

/** The last number of `position`: which child of its parent the step is. */
export function childNumber(position: string): number {
  return Number(position.slice(position.lastIndexOf('.') + 1));
}

export function stepAt(steps: Step[], position: string | undefined): Step | undefined {
  return steps.find((step) => step.position === position);
}

/** The steps right below `position`. */
export function childrenOf(steps: Step[], position: string): Step[] {
  return steps.filter((step) => step.position !== '' && parentOf(step.position) === position);
}

/** A parameter as text: a keyword, a number, or a data value that is UTF-8. */
export function textOf(step: Step | undefined, name: string): string | undefined {
  const value = step?.params[name];
  switch (typeof value) {
    case 'string':
      return value;
    case 'number':
      return String(value);
    case 'object':
      if (value !== null && !Array.isArray(value) && typeof value['text'] === 'string') {
        return value['text'];
      }
      return undefined;
    default:
      return undefined;
  }
}

/** A parameter as a count. */
export function countOf(step: Step | undefined, name: string): number | undefined {
  const value = step?.params[name];
  return typeof value === 'number' ? value : undefined;
}

/** A parameter that holds a position, in the text form. */
export function positionOf(step: Step | undefined, name: string): string | undefined {
  const value = step?.params[name];
  return Array.isArray(value) ? value.join('.') : undefined;
}

/** The body lines that the parameter `places` names, from 1. */
export function placesOf(step: Step): number[] {
  const { place, places } = step.params;
  const lines: number[] = [];
  for (const item of [place ?? null, ...(Array.isArray(places) ? places : [])]) {
    if (item !== null && typeof item === 'object' && !Array.isArray(item)) {
      const { line } = item;
      if (typeof line === 'number') {
        lines.push(line);
      }
    }
  }
  return lines;
}
