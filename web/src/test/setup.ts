import '@testing-library/jest-dom/vitest';
import { afterEach } from 'vitest';
import { cleanup } from '@testing-library/react';

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  localStorage.clear();
  // replaceState (not location.hash) so no stray hashchange leaks into the next test.
  window.history.replaceState(null, '', '/');
});
