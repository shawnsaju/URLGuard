import React from 'react';
import { NavLink } from 'react-router-dom';

export default function Navbar() {
  return (
    <nav className="navbar">
      <div className="navbar-inner">
        <NavLink to="/" className="navbar-brand">
          <div className="navbar-logo">🛡️</div>
          <span className="navbar-title">URLGuard</span>
        </NavLink>

        <ul className="navbar-nav">
          <li>
            <NavLink
              to="/"
              end
              className={({ isActive }) => (isActive ? 'active' : '')}
            >
              <span>⚡</span>
              Scanner
            </NavLink>
          </li>
          <li>
            <NavLink
              to="/history"
              className={({ isActive }) => (isActive ? 'active' : '')}
            >
              <span>📋</span>
              History
            </NavLink>
          </li>
          <li>
            <span className="navbar-badge">ML-Powered</span>
          </li>
        </ul>
      </div>
    </nav>
  );
}
