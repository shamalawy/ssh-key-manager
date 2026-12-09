import { describe, expect, it } from 'vitest';

import { actualStateLabel, desiredStateLabel, plural } from './format';

describe('format helpers', () => {
  it('pluralizes regular and custom nouns cleanly', () => {
    expect(plural(0, 'key')).toBe('0 keys');
    expect(plural(1, 'key')).toBe('1 key');
    expect(plural(2, 'key')).toBe('2 keys');
    expect(plural(1, 'entry', 'entries')).toBe('1 entry');
    expect(plural(3, 'entry', 'entries')).toBe('3 entries');
  });

  it('formats desired deploy states in plain English', () => {
    expect(desiredStateLabel('present')).toBe('deployed');
    expect(desiredStateLabel('absent')).toBe('removed');
    expect(desiredStateLabel('custom')).toBe('custom');
  });

  it('formats actual deploy states in plain English', () => {
    expect(actualStateLabel({ actual_state: 'present', auth_verified_at: '2026-01-01T00:00:00Z' })).toBe(
      'deployed & verified',
    );
    expect(actualStateLabel({ actual_state: 'present' })).toBe('deployed');
    expect(actualStateLabel({ actual_state: 'absent' })).toBe('not deployed');
    expect(actualStateLabel({ actual_state: 'error' })).toBe('failed');
    expect(actualStateLabel({ actual_state: 'unknown' })).toBe('not applied');
  });
});
