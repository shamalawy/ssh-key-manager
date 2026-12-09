import type { Assignment } from '../core/models';

/** Formats a count with proper singular/plural noun grammar. */
export function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

/** Formats an assignment's desired state in plain English. */
export function desiredStateLabel(state: string): string {
  switch (state) {
    case 'present':
      return 'deployed';
    case 'absent':
      return 'removed';
    default:
      return state;
  }
}

/** Formats an assignment's actual state on a server in plain English. */
export function actualStateLabel(a: Pick<Assignment, 'actual_state' | 'auth_verified_at'>): string {
  switch (a.actual_state) {
    case 'present':
      return a.auth_verified_at ? 'deployed & verified' : 'deployed';
    case 'absent':
      return 'not deployed';
    case 'error':
      return 'failed';
    default:
      return 'not applied';
  }
}
