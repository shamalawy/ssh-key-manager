import { signal } from '@angular/core';
import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { describe, expect, it, vi } from 'vitest';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { DeployPage } from './deploy';

function makeFixture(overrides: {
  createAssignment?: ReturnType<typeof vi.fn>;
  deleteAssignment?: ReturnType<typeof vi.fn>;
  deploy?: ReturnType<typeof vi.fn>;
  deliverConsumer?: ReturnType<typeof vi.fn>;
  rebindConsumer?: ReturnType<typeof vi.fn>;
} = {}) {
  const apiMock = {
    listTargets: vi.fn().mockReturnValue(
      of({
        items: [
          { id: 't1', name: 'web-01', kind: 'linux', connector: 'linux', address: '10.0.0.1', port: 22, tags: [], enabled: true, is_canary: false, health: 'healthy', drift_state: 'in_sync', reconcile_mode: 'report_only', created_at: '' },
          { id: 't2', name: 'web-02', kind: 'linux', connector: 'linux', address: '10.0.0.2', port: 22, tags: [], enabled: true, is_canary: false, health: 'healthy', drift_state: 'in_sync', reconcile_mode: 'report_only', created_at: '' },
        ],
        total: 2,
      }),
    ),
    listPrincipals: vi.fn().mockImplementation((targetId: string) =>
      of({
        items: [
          {
            id: targetId === 't1' ? 'p1' : 'p2',
            target_id: targetId,
            username: 'deploy',
            use_sudo: false,
            enabled: true,
          },
        ],
        total: 1,
      }),
    ),
    listAssignments: vi.fn().mockReturnValue(
      of({
        items: [
          {
            id: 'a1',
            key_id: 'k1',
            target_id: 't1',
            principal_id: 'p1',
            options: [],
            desired_state: 'present',
            actual_state: 'present',
            key_name: 'prod-key',
            target_name: 'web-01',
            username: 'deploy',
          },
        ],
        total: 1,
      }),
    ),
    listConsumers: vi.fn().mockReturnValue(
      of({
        items: [
          { id: 'c1', key_id: 'k1', name: 'ci-ok', kind: 'webhook', config: {}, enabled: true, created_at: '', updated_at: '' },
          { id: 'c2', key_id: 'k2', name: 'ci-fail', kind: 'webhook', config: {}, enabled: true, created_at: '', updated_at: '' },
        ],
        total: 2,
      }),
    ),
    listKeys: vi.fn().mockReturnValue(
      of({
        items: [
          { id: 'k1', name: 'prod-key', algorithm: 'ed25519', fingerprint_sha256: 'SHA256:1', public_key: 'ssh-ed25519 A', generation: 1, key_class: 'standard', status: 'active', tags: [], compliant: true, compliance_notes: '', has_private_key: true, created_at: '' },
        ],
        total: 1,
      }),
    ),
    createAssignment: overrides.createAssignment ?? vi.fn().mockReturnValue(of({ id: 'a2' })),
    deleteAssignment: overrides.deleteAssignment ?? vi.fn().mockReturnValue(of({})),
    deploy: overrides.deploy ?? vi.fn().mockReturnValue(
      of({
        changed: true,
        dry_run: true,
        added: ['k1'],
        removed: [],
        diff: '+ssh-ed25519 A',
        key_count: 1,
        target_name: 'web-02',
        username: 'deploy',
      }),
    ),
    deliverConsumer: overrides.deliverConsumer ?? vi.fn().mockReturnValue(of({})),
    rebindConsumer: overrides.rebindConsumer ?? vi.fn().mockReturnValue(of({})),
  };

  const authMock = {
    can: () => true,
    identity: signal(null),
  };

  TestBed.configureTestingModule({
    imports: [DeployPage],
    providers: [
      provideZonelessChangeDetection(),
      provideRouter([]),
      { provide: Api, useValue: apiMock },
      { provide: Auth, useValue: authMock },
    ],
  });

  const fixture = TestBed.createComponent(DeployPage);
  fixture.detectChanges();
  return { fixture, apiMock };
}

describe('DeployPage', () => {
  it('keeps existing assignments checked, passes preview include/exclude diffs, and avoids deleting untouched servers on apply', async () => {
    const createAssignment = vi.fn().mockReturnValue(of({ id: 'a2' }));
    const deleteAssignment = vi.fn().mockReturnValue(of({}));
    const deploy = vi.fn().mockReturnValue(
      of({
        changed: true,
        dry_run: false,
        added: ['k1'],
        removed: [],
        diff: '+ssh-ed25519 A',
        key_count: 1,
        target_name: 'web-02',
        username: 'deploy',
      }),
    );

    const { fixture } = makeFixture({ createAssignment, deleteAssignment, deploy });
    const comp = fixture.componentInstance as unknown as {
      selectKey: (id: string | null) => void;
      toggleRow: (k: string, checked: boolean) => void;
      toggleAllRows: (checked: boolean) => void;
      runPreviews: () => void;
      apply: () => void;
      allRows: () => { key: string; checked: boolean }[];
    };

    comp.selectKey('k1');
    fixture.detectChanges();

    // web-01 (existing assignment) starts checked; web-02 starts unchecked
    expect(comp.allRows().find((r) => r.key === 't1:p1')?.checked).toBe(true);
    expect(comp.allRows().find((r) => r.key === 't2:p2')?.checked).toBe(false);

    // Select all visible -> both checked
    comp.toggleAllRows(true);
    fixture.detectChanges();
    expect(comp.allRows().every((r) => r.checked)).toBe(true);

    // Preview passes include_key_ids for web-02 only
    comp.runPreviews();
    fixture.detectChanges();
    expect(deploy).toHaveBeenCalledWith(
      expect.objectContaining({ target_id: 't2', principal_id: 'p2', dry_run: true, include_key_ids: ['k1'] }),
    );
    expect(deploy).toHaveBeenCalledWith(
      expect.objectContaining({ target_id: 't1', principal_id: 'p1', dry_run: true, include_key_ids: undefined }),
    );

    // Apply creates assignment for web-02 and never deletes web-01
    comp.apply();
    await new Promise((r) => setTimeout(r, 0));
    fixture.detectChanges();

    expect(createAssignment).toHaveBeenCalledTimes(1);
    expect(deleteAssignment).not.toHaveBeenCalled();
  });

  it('surfaces createAssignment errors instead of swallowing them and reports failed client deliveries', async () => {
    const createAssignment = vi.fn().mockReturnValue(throwError(() => new Error('assignment denied')));
    const rebindConsumer = vi.fn().mockReturnValue(throwError(() => new Error('vault unreachable')));

    const { fixture } = makeFixture({ createAssignment, rebindConsumer });
    const comp = fixture.componentInstance as unknown as {
      selectKey: (id: string | null) => void;
      toggleRow: (k: string, checked: boolean) => void;
      runPreviews: () => void;
      apply: () => void;
      toggleConsumer: (id: string, checked: boolean) => void;
      deployClients: () => void;
      error: () => string | null;
      applyResults: () => Record<string, { error?: string }>;
    };

    comp.selectKey('k1');
    comp.toggleRow('t2:p2', true);
    comp.runPreviews();
    comp.apply();
    await new Promise((r) => setTimeout(r, 0));
    fixture.detectChanges();

    expect(comp.applyResults()['t2:p2']?.error).toContain('assignment denied');
    expect(comp.error()).toContain('1 login failed during deployment');

    comp.toggleConsumer('c2', true);
    comp.deployClients();
    fixture.detectChanges();
    expect(comp.error()).toContain('1 client failed');
  });
});
