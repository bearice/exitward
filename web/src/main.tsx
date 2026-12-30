import { createRoot } from 'react-dom/client';
import { App } from './App';
import { initialTheme } from './components/Shell';
import './styles/app.css';
import './styles/react.css';

document.documentElement.dataset.theme = initialTheme();
const root = document.getElementById('root');
if (root) createRoot(root).render(<App />);
