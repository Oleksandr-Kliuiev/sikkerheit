import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it } from 'vitest';
import { dictionaries, I18nProvider } from '../i18n/i18n';
import { glossaryWords, Reason, Rich, Term } from './Hint';

afterEach(cleanup);

describe('Term', () => {
  it('is a button that opens the glossary text of its word in a popover', () => {
    render(<I18nProvider initial="nb"><MemoryRouter><p>Se <Term word="dekning" /></p></MemoryRouter></I18nProvider>);
    const button = screen.getByRole('button', { name: 'Dekning' });
    const bubble = document.getElementById(button.getAttribute('popovertarget')!)!;
    expect(bubble.getAttribute('popover')).toBe('auto');
    expect(bubble.getAttribute('role')).toBe('dialog');
    expect(bubble.textContent).toContain('Hvor mange av kontrollpunktene i policyen som har et ferskt resultat.');
    expect(bubble.textContent).toContain('Eksempel:');
    // A closed popover is hidden from the accessibility tree until the word is pressed.
    expect(screen.getByRole('link', { name: 'Se i ordlisten', hidden: true }).getAttribute('href')).toBe('/help#ord-dekning');
    // The close button names its job and closes this popover.
    const close = screen.getByRole('button', { name: 'Lukk forklaringen', hidden: true });
    expect(close.getAttribute('popovertarget')).toBe(bubble.id);
    expect(close.getAttribute('popovertargetaction')).toBe('hide');
  });

  it('starts with a small letter inside a sentence, except words that begin with a name', () => {
    render(<I18nProvider initial="nb"><MemoryRouter>
      <p>Har <Term word="fersk" inline /> og en <Term word="atera" inline />.</p>
    </MemoryRouter></I18nProvider>);
    expect(screen.getByRole('button', { name: 'ferske data' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Atera-sak' })).toBeTruthy();
  });

  it('links to the glossary outside the router too', () => {
    render(<I18nProvider initial="en"><Term word="tenant" /></I18nProvider>);
    expect(screen.getByRole('link', { name: 'See the glossary', hidden: true }).getAttribute('href')).toBe('/help#ord-tenant');
  });

  it('has a title, a text and an example for every word in every language', () => {
    for (const language of ['nb', 'nn', 'en'] as const) {
      for (const word of glossaryWords) {
        for (const part of ['title', 'text', 'example']) {
          expect(dictionaries[language][`glossary.${word}.${part}`]?.trim(), `${language} ${word} ${part}`).toBeTruthy();
        }
      }
    }
  });
});

describe('Rich', () => {
  it('puts nodes where the sentence has placeholders', () => {
    render(<p data-testid="line"><Rich text="Ett {a} og to {b}." parts={{ a: <strong>ord</strong>, b: <em>ord</em> }} /></p>);
    const line = screen.getByTestId('line');
    expect(line.textContent).toBe('Ett ord og to ord.');
    expect(line.querySelector('strong')?.textContent).toBe('ord');
    expect(line.querySelector('em')?.textContent).toBe('ord');
  });
});

describe('Reason', () => {
  it('explains why a check has no answer and what to do', () => {
    render(<I18nProvider initial="nb"><p><Reason code="clock_inconsistent" /></p></I18nProvider>);
    const button = screen.getByRole('button', { name: 'Klokken på enheten er feil' });
    const bubble = document.getElementById(button.getAttribute('popovertarget')!)!;
    expect(bubble.textContent).toContain('Rett klokken');
  });

  it('shows an unexpected code as a code, never as a dictionary key', () => {
    render(<I18nProvider initial="nb"><p><Reason code="brand_new_reason" /></p></I18nProvider>);
    expect(document.body.textContent).toBe('brand_new_reason');
    expect(document.body.textContent).not.toContain('reason.');
  });
});
