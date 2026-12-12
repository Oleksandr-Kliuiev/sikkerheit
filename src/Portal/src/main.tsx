import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import { ApiError } from './api/client';
import { Root } from './App';
import { I18nProvider } from './i18n/i18n';
import './styles/theme.css';
import './styles.css';
import './styles/forms-tables.css';
import './styles/dialogs.css';
import './styles/workflows.css';
import './styles/template-library.css';
import './styles/vardahei.css';
import './styles/customer-status.css';
import './styles/backups.css';
import './styles/revisions.css';
import './styles/directory.css';
import './styles/explain.css';
import './styles/report-builder.css';
import './styles/installation.css';
import './styles/finding-groups.css';
import './styles/deviation-dialog.css';
import './styles/navigation.css';
import './styles/terrain.css';
import './styles/overview.css';
import './styles/weekly-chart.css';
import './styles/lists.css';
import './styles/portal-type.css';
import './styles/access.css';
import './styles/customer-workspace.css';
import './styles/records.css';
import './styles/tasks.css';
import './styles/interaction.css';
import { AppBoundary } from './components/ErrorBoundary';
import { ToastProvider } from './components/Toasts';
import { bootPreferences, PreferencesProvider } from './lib/preferences';

// Theme and motion choices land on <html> before the first paint.
bootPreferences();

/**
 * An expired session anywhere sends the person back to sign-in: the session query is checked again. Its own 401
 * is the sign-in state itself and must not trigger another check.
 */
function onError(error: unknown, key?: readonly unknown[]) {
  if (error instanceof ApiError && error.status === 401 && key?.[0] !== 'me') {
    void client.invalidateQueries({ queryKey: ['me'] });
  }
}

const client: QueryClient = new QueryClient({
  queryCache: new QueryCache({ onError: (error, query) => onError(error, query.queryKey) }),
  mutationCache: new MutationCache({ onError: (error) => onError(error) }),
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      retry: (count, error) => !(error instanceof ApiError && error.status >= 400 && error.status < 500) && count < 2,
      refetchOnWindowFocus: true,
    },
  },
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <I18nProvider>
        <AppBoundary>
          <PreferencesProvider>
            <ToastProvider>
              <BrowserRouter>
                <Root />
              </BrowserRouter>
            </ToastProvider>
          </PreferencesProvider>
        </AppBoundary>
      </I18nProvider>
    </QueryClientProvider>
  </StrictMode>,
);
