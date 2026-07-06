import React, { useEffect, useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { getHistory, getStats, clearHistory } from '../services/api';

/* ── Helpers ─────────────────────────────────────── */
function formatTime(iso) {
  const d = new Date(iso);
  const now = new Date();
  const diffMs = now - d;
  const diffMin = Math.floor(diffMs / 60000);
  const diffHr  = Math.floor(diffMs / 3600000);
  const diffDay = Math.floor(diffMs / 86400000);

  if (diffMin < 1)  return 'Just now';
  if (diffMin < 60) return `${diffMin}m ago`;
  if (diffHr  < 24) return `${diffHr}h ago`;
  if (diffDay < 7)  return `${diffDay}d ago`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function formatFullTime(iso) {
  return new Date(iso).toLocaleString('en-US', {
    month: 'short', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function getRiskClass(score) {
  if (score >= 70) return 'risk-critical';
  if (score >= 40) return 'risk-medium';
  return 'risk-safe';
}

function getRiskLabel(score) {
  if (score >= 70) return 'High';
  if (score >= 40) return 'Medium';
  return 'Low';
}

/* ── Animated counter ────────────────────────────── */
function AnimatedNumber({ value }) {
  const [display, setDisplay] = useState(0);
  useEffect(() => {
    let start = 0;
    const end = Number(value) || 0;
    if (end === 0) { setDisplay(0); return; }
    const step = Math.ceil(end / 20);
    const timer = setInterval(() => {
      start = Math.min(start + step, end);
      setDisplay(start);
      if (start >= end) clearInterval(timer);
    }, 40);
    return () => clearInterval(timer);
  }, [value]);
  return <>{display}</>;
}

/* ── Mini threat bar ─────────────────────────────── */
function ThreatBar({ score, label }) {
  const cls = getRiskClass(score);
  return (
    <div className="hist-threat-bar-wrap">
      <div className="hist-threat-bar-track">
        <div className={`hist-threat-bar-fill ${cls}`} style={{ width: `${score}%` }} />
      </div>
      <span className={`hist-threat-num ${cls}`}>{score}</span>
    </div>
  );
}

/* ── Confirm Modal ───────────────────────────────── */
function ConfirmModal({ onConfirm, onCancel }) {
  return (
    <div className="hist-modal-overlay" onClick={onCancel}>
      <div className="hist-modal" onClick={e => e.stopPropagation()}>
        <div className="hist-modal-icon">🗑️</div>
        <h3 className="hist-modal-title">Clear All History?</h3>
        <p className="hist-modal-body">
          This will permanently delete all <strong>scan records</strong>. This action cannot be undone.
        </p>
        <div className="hist-modal-actions">
          <button className="hist-modal-cancel" onClick={onCancel}>Cancel</button>
          <button className="hist-modal-confirm" onClick={onConfirm}>Yes, Clear All</button>
        </div>
      </div>
    </div>
  );
}

/* ── Main Component ──────────────────────────────── */
export default function ScanHistory() {
  const [history, setHistory]       = useState([]);
  const [stats, setStats]           = useState(null);
  const [filter, setFilter]         = useState('all');
  const [search, setSearch]         = useState('');
  const [loading, setLoading]       = useState(true);
  const [error, setError]           = useState('');
  const [showConfirm, setShowConfirm] = useState(false);
  const [clearing, setClearing]     = useState(false);
  const [sortDir, setSortDir]       = useState('desc'); // newest first
  const [expandedRow, setExpandedRow] = useState(null);

  useEffect(() => {
    fetchData();
  }, []);

  const fetchData = async () => {
    try {
      setLoading(true);
      setError('');
      const [histData, statsData] = await Promise.all([getHistory(), getStats()]);
      setHistory(histData.results ?? histData);
      setStats(statsData);
    } catch {
      setError('Failed to load history. Make sure the backend is running.');
    } finally {
      setLoading(false);
    }
  };

  const handleClear = async () => {
    setShowConfirm(false);
    try {
      setClearing(true);
      await clearHistory();
      setHistory([]);
      setStats({ total_scans: 0, malicious_count: 0, safe_count: 0 });
    } catch {
      setError('Failed to clear history.');
    } finally {
      setClearing(false);
    }
  };

  const filtered = useMemo(() => {
    let list = history;
    if (filter !== 'all') list = list.filter(h => h.label === filter);
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      list = list.filter(h =>
        h.url.toLowerCase().includes(q) ||
        (h.ip_address || '').toLowerCase().includes(q)
      );
    }
    if (sortDir === 'asc') list = [...list].reverse();
    return list;
  }, [history, filter, search, sortDir]);

  const maliciousRatio = stats && stats.total_scans > 0
    ? Math.round((stats.malicious_count / stats.total_scans) * 100)
    : 0;

  return (
    <div className="container page">
      {showConfirm && (
        <ConfirmModal
          onConfirm={handleClear}
          onCancel={() => setShowConfirm(false)}
        />
      )}

      <div className="hist-page">

        {/* ── Hero Header ── */}
        <div className="hist-hero">
          <div className="hist-hero-left">
            <div className="hist-eyebrow">
              <span className="hist-eyebrow-dot" />
              Scan Records
            </div>
            <h1 className="hist-title">
              URL Scan <span className="hist-title-accent">History</span>
            </h1>
            <p className="hist-subtitle">
              A complete log of all URLs analyzed by URLGuard — up to the last 50 records.
            </p>
          </div>
          <div className="hist-hero-actions">
            <button
              className="hist-refresh-btn"
              onClick={fetchData}
              disabled={loading}
              title="Refresh"
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="23 4 23 10 17 10" /><polyline points="1 20 1 14 7 14" />
                <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
              </svg>
              Refresh
            </button>
            <button
              className="hist-clear-btn"
              onClick={() => setShowConfirm(true)}
              disabled={loading || clearing || history.length === 0}
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="3 6 5 6 21 6" /><path d="M19 6l-1 14H6L5 6" /><path d="M10 11v6" /><path d="M14 11v6" /><path d="M9 6V4h6v2" />
              </svg>
              {clearing ? 'Clearing…' : 'Clear History'}
            </button>
          </div>
        </div>

        {/* ── Stats Row ── */}
        {stats && (
          <div className="hist-stats-row">
            <div className="hist-stat-card hist-stat-cyan">
              <div className="hist-stat-icon-wrap">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
                </svg>
              </div>
              <div className="hist-stat-body">
                <div className="hist-stat-val hist-stat-val-cyan">
                  <AnimatedNumber value={stats.total_scans} />
                </div>
                <div className="hist-stat-label">Total Scans</div>
              </div>
            </div>

            <div className="hist-stat-card hist-stat-red">
              <div className="hist-stat-icon-wrap">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" />
                </svg>
              </div>
              <div className="hist-stat-body">
                <div className="hist-stat-val hist-stat-val-red">
                  <AnimatedNumber value={stats.malicious_count} />
                </div>
                <div className="hist-stat-label">Malicious</div>
              </div>
            </div>

            <div className="hist-stat-card hist-stat-green">
              <div className="hist-stat-icon-wrap">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" /><polyline points="22 4 12 14.01 9 11.01" />
                </svg>
              </div>
              <div className="hist-stat-body">
                <div className="hist-stat-val hist-stat-val-green">
                  <AnimatedNumber value={stats.safe_count} />
                </div>
                <div className="hist-stat-label">Safe</div>
              </div>
            </div>

            <div className="hist-stat-card hist-stat-orange">
              <div className="hist-stat-icon-wrap">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <line x1="18" y1="20" x2="18" y2="10" /><line x1="12" y1="20" x2="12" y2="4" /><line x1="6" y1="20" x2="6" y2="14" />
                </svg>
              </div>
              <div className="hist-stat-body">
                <div className="hist-stat-val hist-stat-val-orange">
                  {maliciousRatio}%
                </div>
                <div className="hist-stat-label">Threat Rate</div>
              </div>
            </div>
          </div>
        )}

        {/* ── Controls Bar ── */}
        <div className="hist-controls">
          <div className="hist-filters">
            {[
              { key: 'all',       label: 'All',       icon: '◉' },
              { key: 'safe',      label: 'Safe',      icon: '✓' },
              { key: 'malicious', label: 'Malicious', icon: '⚠' },
            ].map(({ key, label, icon }) => (
              <button
                key={key}
                id={`hist-filter-${key}`}
                className={`hist-filter-btn ${filter === key ? 'hist-filter-active' : ''} hist-filter-${key}`}
                onClick={() => setFilter(key)}
              >
                <span className="hist-filter-icon">{icon}</span>
                {label}
                <span className="hist-filter-count">
                  {key === 'all'
                    ? history.length
                    : history.filter(h => h.label === key).length}
                </span>
              </button>
            ))}
          </div>

          <div className="hist-search-sort">
            <div className="hist-search-wrap">
              <svg className="hist-search-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
              <input
                className="hist-search"
                type="text"
                placeholder="Search URL or IP…"
                value={search}
                onChange={e => setSearch(e.target.value)}
              />
              {search && (
                <button className="hist-search-clear" onClick={() => setSearch('')}>×</button>
              )}
            </div>
            <button
              className="hist-sort-btn"
              onClick={() => setSortDir(d => d === 'desc' ? 'asc' : 'desc')}
              title={sortDir === 'desc' ? 'Newest first' : 'Oldest first'}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round"
                style={{ transform: sortDir === 'asc' ? 'scaleY(-1)' : 'none', transition: 'transform 0.2s' }}>
                <line x1="12" y1="5" x2="12" y2="19" /><polyline points="19 12 12 19 5 12" />
              </svg>
              {sortDir === 'desc' ? 'Newest' : 'Oldest'}
            </button>
          </div>
        </div>

        {/* ── Table Card ── */}
        <div className="glass-card hist-table-card">

          {/* sticky table header row */}
          <div className="hist-table-head">
            <div className="hist-th hist-col-num">#</div>
            <div className="hist-th hist-col-url">URL</div>
            <div className="hist-th hist-col-verdict">Verdict</div>
            <div className="hist-th hist-col-threat">Threat Score</div>
            <div className="hist-th hist-col-ip">IP Address</div>
            <div className="hist-th hist-col-time">Scanned</div>
          </div>

          {/* body */}
          <div className="hist-table-body">
            {loading ? (
              <div className="hist-state-center">
                <div className="hist-spinner" />
                <p className="hist-state-text">Loading history…</p>
              </div>
            ) : error ? (
              <div className="hist-state-center">
                <div className="hist-state-icon hist-state-icon-error">⚠️</div>
                <p className="hist-state-title">Connection Error</p>
                <p className="hist-state-text">{error}</p>
                <button className="hist-retry-btn" onClick={fetchData}>Try Again</button>
              </div>
            ) : filtered.length === 0 ? (
              <div className="hist-state-center">
                <div className="hist-state-icon">
                  {history.length === 0 ? '🔍' : '🗂️'}
                </div>
                <p className="hist-state-title">
                  {history.length === 0 ? 'No scans yet' : 'No matching records'}
                </p>
                <p className="hist-state-text">
                  {history.length === 0
                    ? 'Start scanning URLs to build your history.'
                    : 'Try adjusting your search or filter.'}
                </p>
                {history.length === 0 && (
                  <Link to="/" className="hist-start-btn">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                      <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
                    </svg>
                    Start Scanning
                  </Link>
                )}
              </div>
            ) : (
              filtered.map((item, idx) => {
                const score = item.threat_score ?? item.risk_score ?? 0;
                const isExpanded = expandedRow === item.id;
                return (
                  <div
                    key={item.id}
                    className={`hist-row ${item.label} ${isExpanded ? 'hist-row-expanded' : ''}`}
                    onClick={() => setExpandedRow(isExpanded ? null : item.id)}
                  >
                    {/* Main row */}
                    <div className="hist-row-main">
                      <div className="hist-col-num">
                        <span className="hist-row-num">{idx + 1}</span>
                      </div>

                      <div className="hist-col-url">
                        <div className="hist-url-text" title={item.url}>{item.url}</div>
                      </div>

                      <div className="hist-col-verdict">
                        <span className={`hist-verdict-badge hist-verdict-${item.label}`}>
                          {item.label === 'malicious' ? (
                            <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/></svg>
                          ) : (
                            <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                          )}
                          {item.label.toUpperCase()}
                        </span>
                      </div>

                      <div className="hist-col-threat">
                        <ThreatBar score={score} label={item.label} />
                      </div>

                      <div className="hist-col-ip">
                        <span className="hist-ip-text">
                          {item.ip_address || <span className="hist-na">—</span>}
                        </span>
                      </div>

                      <div className="hist-col-time">
                        <span className="hist-time-rel" title={formatFullTime(item.scanned_at)}>
                          {formatTime(item.scanned_at)}
                        </span>
                      </div>
                    </div>

                    {/* Expanded detail */}
                    {isExpanded && (
                      <div className="hist-row-detail" onClick={e => e.stopPropagation()}>
                        <div className="hist-detail-grid">
                          <div className="hist-detail-item">
                            <span className="hist-detail-label">Full URL</span>
                            <span className="hist-detail-val hist-detail-url">{item.url}</span>
                          </div>
                          <div className="hist-detail-item">
                            <span className="hist-detail-label">IP Address</span>
                            <span className="hist-detail-val">{item.ip_address || '—'}</span>
                          </div>
                          <div className="hist-detail-item">
                            <span className="hist-detail-label">Threat Score</span>
                            <span className={`hist-detail-val hist-detail-score ${getRiskClass(score)}`}>
                              {score}/100 · {getRiskLabel(score)} Risk
                            </span>
                          </div>
                          <div className="hist-detail-item">
                            <span className="hist-detail-label">Scanned At</span>
                            <span className="hist-detail-val">{formatFullTime(item.scanned_at)}</span>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>

          {/* footer */}
          {!loading && !error && filtered.length > 0 && (
            <div className="hist-table-foot">
              <span>
                Showing <strong>{filtered.length}</strong> of <strong>{history.length}</strong> records
              </span>
              {search && (
                <button className="hist-foot-clear" onClick={() => setSearch('')}>
                  Clear search
                </button>
              )}
            </div>
          )}
        </div>

      </div>
    </div>
  );
}
