import { expect, it } from 'vitest';
import { languages, translate } from '../i18n/i18n';
import { codeParts, findingHelp, helpedChecks } from './finding-help';

it('every check with its own help has risk, a manual check, steps and what closes it in every language', () => {
  for (const language of languages) {
    const t = (key: string, values?: Record<string, string | number>) => translate(language, key, values);
    for (const check of helpedChecks) {
      const help = findingHelp(check, 'Anbefaling', t);
      expect(help.risk, `${check} ${language}`).toBeTruthy();
      expect(help.verify, `${check} ${language}`).toBeTruthy();
      expect(help.steps.length, `${check} ${language}`).toBeGreaterThan(0);
      expect(help.closes, `${check} ${language}`).toBeTruthy();
      expect(codeParts(help.verify!).length, check).toBeGreaterThan(0);
    }
  }
});

it('falls back to the recommendation of the service, never to an empty block', () => {
  const t = (key: string) => translate('nb', key);
  const help = findingHelp('XYZ-001', 'Gjør dette.', t);
  expect(help.steps).toEqual(['Gjør dette.']);
  expect(help.verify).toBeNull();
});

it('splits code from text', () => {
  expect(codeParts('Kjør `net accounts` nå.')).toEqual([{ text: 'Kjør ', code: false }, { text: 'net accounts', code: true }, { text: ' nå.', code: false }]);
});

it('keeps the bracket, the comma and the full stop beside a short command', () => {
  expect(codeParts('Les av (`net user`, `net accounts`).')).toEqual([
    { text: 'Les av ', code: false }, { text: 'net user', code: true, before: '(', after: ',' }, { text: ' ', code: false },
    { text: 'net accounts', code: true, after: ').' }]);
  expect(codeParts('`a`/`b`')).toEqual([{ text: 'a', code: true, after: '/' }, { text: 'b', code: true }]);
});

it('gives a command too long for a line a block of its own, without the bracket and the full stop around it', () => {
  const command = 'Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard';
  expect(codeParts(`Kontroller på PC-en (\`${command}\`) og oppdater. `)).toEqual([
    { text: 'Kontroller på PC-en', code: false }, { text: command, code: true, block: true }, { text: 'og oppdater. ', code: false }]);
  expect(codeParts(`Kjør \`${command}\`.`)).toEqual([{ text: 'Kjør ', code: false }, { text: command, code: true, block: true }]);
});

it('leaves no text of the guidance beginning with the punctuation of a command, and no mark of a command in the words', () => {
  for (const language of languages) {
    const t = (key: string, values?: Record<string, string | number>) => translate(language, key, values);
    for (const check of helpedChecks) {
      const help = findingHelp(check, 'Anbefaling', t);
      expect(help.risk, `${check} ${language}`).not.toContain('`');
      expect(help.closes, `${check} ${language}`).not.toContain('`');
      for (const value of [help.verify!, ...help.steps, help.note ?? '']) {
        const parts = codeParts(value);
        parts.forEach((part, index) => {
          if (parts[index - 1]?.block) expect(part.text, `${check} ${language}`).not.toMatch(/^[).,;:]/);
          if (!part.code && parts[index - 1]?.code) expect(part.text, `${check} ${language}`).not.toMatch(/^[^\s\p{L}\p{N}«(]/u);
          // A command is copied as it stands: a no-break space in it would not run.
          if (part.code) expect(part.text, `${check} ${language}`).not.toMatch(/[\u00a0\u2060]/);
        });
      }
    }
  }
});
