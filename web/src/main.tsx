import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import { watchTheme } from './lib/theme';
import './styles/tokens.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/kit.css';
import './styles/workspace.css';
import './styles/permissions.css';

watchTheme();

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
