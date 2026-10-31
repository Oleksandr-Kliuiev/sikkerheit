import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { I18nProvider } from '../../../i18n/i18n';
import { CheckNames } from './shared';

afterEach(cleanup);

it('names exactly the three reviewed web checks and keeps unknown template identifiers opaque', () => {
  render(<I18nProvider initial="en"><CheckNames checks={['sikkerheit-directory-index', 'sikkerheit-git-head',
    'sikkerheit-docker-catalog', 'unapproved-secret-template', 'constructor']} /></I18nProvider>);
  expect(screen.getByText('Public directory index, Exposed Git HEAD, Public container registry catalog, Agreed rule, Agreed rule')).toBeTruthy();
  expect(document.body.textContent).not.toContain('unapproved-secret-template');
});
