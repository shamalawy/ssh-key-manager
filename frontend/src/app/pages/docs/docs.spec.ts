import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { describe, expect, it } from 'vitest';

import { DocsPage } from './docs';

describe('DocsPage', () => {
  it('renders all 11 documentation guides and 10 inline SVG diagrams', () => {
    TestBed.configureTestingModule({
      imports: [DocsPage],
      providers: [provideZonelessChangeDetection(), provideRouter([])],
    });

    const fixture = TestBed.createComponent(DocsPage);
    fixture.detectChanges();

    const sections = fixture.nativeElement.querySelectorAll('section.doc-section');
    const diagrams = fixture.nativeElement.querySelectorAll('.diagram-card svg');
    const tocLinks = fixture.nativeElement.querySelectorAll('nav.toc a');

    expect(sections.length).toBe(11);
    expect(diagrams.length).toBe(10);
    expect(tocLinks.length).toBe(11);
    expect(fixture.nativeElement.textContent).toContain('Showing 11 of 11 guides');
  });

  it('filters guides by keyword, shows empty state for no matches, and resets on clear', async () => {
    TestBed.configureTestingModule({
      imports: [DocsPage],
      providers: [provideZonelessChangeDetection(), provideRouter([])],
    });

    const fixture = TestBed.createComponent(DocsPage);
    fixture.detectChanges();
    await fixture.whenStable();

    const search = fixture.nativeElement.querySelector('input[name="docs-search"]') as HTMLInputElement;
    search.value = 'envelope';
    search.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    const matched = fixture.nativeElement.querySelectorAll('section.doc-section');
    expect(matched.length).toBe(1);
    expect(matched[0].id).toBe('doc-security-permissions');
    expect(fixture.nativeElement.textContent).toContain('Showing 1 of 11 guides');

    search.value = 'nonexistent-topic-xyz';
    search.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelectorAll('section.doc-section').length).toBe(0);
    expect(fixture.nativeElement.textContent).toContain('No guides match "nonexistent-topic-xyz"');

    const showAllBtn = (
      Array.from(fixture.nativeElement.querySelectorAll('button')) as HTMLButtonElement[]
    ).find((b) => b.textContent?.includes('Show all guides'))!;
    showAllBtn.click();
    fixture.detectChanges();

    expect(fixture.nativeElement.querySelectorAll('section.doc-section').length).toBe(11);
  });
});
