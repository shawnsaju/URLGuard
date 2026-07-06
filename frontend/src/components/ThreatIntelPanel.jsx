import React, { useState, useEffect } from 'react';

// ── Helpers ─────────────────────────────────────────────────────────

function formatDomainAge(days) {
  if (days === null || days === undefined) return 'Unknown';
  if (days === 0) return 'Registered Today';
  if (days < 30) return `${days} day${days !== 1 ? 's' : ''}`;
  if (days < 365) {
    const months = Math.floor(days / 30);
    return `${months} month${months > 1 ? 's' : ''}`;
  }
  const years = Math.floor(days / 365);
  const months = Math.floor((days % 365) / 30);
  return months > 0 ? `${years}y ${months}mo` : `${years} year${years > 1 ? 's' : ''}`;
}

function getDomainAgeClass(days) {
  if (days === null || days === undefined) return 'neutral';
  if (days < 30) return 'danger';
  if (days < 180) return 'warn';
  return 'safe';
}

// ── Stat Card ─────────────────────────────────────────────────────────

function StatCard({ icon, label, value, valueClass = '', accent = '#00d4ff', sublabel }) {
  return (
    <div className="tip-stat-card" style={{ '--tip-accent': accent }}>
      <div className="tip-stat-icon">{icon}</div>
      <div className="tip-stat-body">
        <div className={`tip-stat-value ${valueClass}`}>{value}</div>
        <div className="tip-stat-label">{label}</div>
        {sublabel && <div className="tip-stat-sublabel">{sublabel}</div>}
      </div>
    </div>
  );
}

// ── Indicator Badge ───────────────────────────────────────────────────

function IndicatorCard({ icon, title, status, statusClass, children }) {
  return (
    <div className={`tip-indicator-card tip-ind-${statusClass}`}>
      <div className="tip-indicator-header">
        <div className="tip-indicator-title">
          <span className="tip-indicator-icon">{icon}</span>
          <span>{title}</span>
        </div>
        <span className={`tip-indicator-badge tip-ind-badge-${statusClass}`}>{status}</span>
      </div>
      <div className="tip-indicator-body">{children}</div>
    </div>
  );
}

// ── Signal pills ──────────────────────────────────────────────────────

function SignalPills({ signals }) {
  if (!signals || signals.length === 0)
    return <div className="tip-clear-msg">None detected</div>;
  return (
    <div className="tip-signal-pills">
      {signals.map((s, i) => <span key={i} className="tip-signal-pill">{s}</span>)}
    </div>
  );
}

// ── Main Component ────────────────────────────────────────────────────

export default function ThreatIntelPanel({ intel }) {
  if (!intel) return null;
  const domainAgeCls = getDomainAgeClass(intel.domain_age_days);

  const webServerDisplay = (() => {
    if (!intel.web_server || intel.web_server === 'Unknown') return { text: 'Unknown', cls: 'neutral' };
    if (intel.web_server === intel.hostname || intel.web_server === intel.bare_domain)
      return { text: `${intel.web_server} (CDN)`, cls: 'neutral' };
    return { text: intel.web_server, cls: 'neutral' };
  })();

  const listStatus = intel.is_whitelisted
    ? { icon: '✅', text: 'Whitelisted', cls: 'safe', color: '#00ff88' }
    : intel.is_blacklisted
    ? { icon: '🚫', text: 'Blacklisted', cls: 'danger', color: '#ff4757' }
    : { icon: '⚪', text: 'Not Listed', cls: 'neutral', color: '#8899bb' };

  return (
    <div className="tip-panel glass-card" id="threat-intel-panel">

      {/* ══ HEADER ══════════════════════════════════════════════════ */}
      <div className="tip-header">
        <div className="tip-header-left">
          <div className="tip-header-icon-wrap" style={{ '--tip-glow': 'rgba(0,212,255,0.2)' }}>
            <span className="tip-header-icon">🛡️</span>
          </div>
          <div>
            <div className="tip-header-title">Threat Intelligence Report</div>
            <div className="tip-header-subtitle">Comprehensive security analysis of the scanned URL</div>
          </div>
        </div>
      </div>


      {/* ══ NETWORK GRID ════════════════════════════════════════════ */}
      <div className="tip-section">
        <div className="tip-section-title">
          <span className="tip-section-dot" style={{ background: '#00d4ff' }} />
          🌐 Network Intelligence
        </div>
        <div className="tip-stats-grid">
          <StatCard
            icon="📡"
            label="IP Address"
            value={intel.ip_address || 'Unresolved'}
            valueClass={intel.ip_address ? '' : 'tip-val-danger'}
            accent={intel.ip_address ? '#00d4ff' : '#ff4757'}
          />
          <StatCard
            icon="🖥️"
            label="Web Server"
            value={webServerDisplay.text}
            accent="#a855f7"
          />
          <StatCard
            icon="🔗"
            label="Hostname"
            value={intel.hostname || '—'}
            accent="#00d4ff"
          />
          <StatCard
            icon="🧭"
            label="Registered Domain"
            value={intel.bare_domain || intel.hostname || '—'}
            accent="#a855f7"
          />
          <StatCard
            icon="🚨"
            label="Risk Level"
            value={intel.risk_level ? intel.risk_level.toUpperCase() : 'UNKNOWN'}
            valueClass={intel.risk_level === 'critical' || intel.risk_level === 'high' ? 'tip-val-danger' : intel.risk_level === 'medium' ? 'tip-val-warn' : 'tip-val-safe'}
            accent={intel.risk_level === 'critical' || intel.risk_level === 'high' ? '#ff4757' : intel.risk_level === 'medium' ? '#ffa726' : '#00ff88'}
          />
        </div>
      </div>

      {/* ══ DOMAIN GRID ═════════════════════════════════════════════ */}
      <div className="tip-section">
        <div className="tip-section-title">
          <span className="tip-section-dot" style={{ background: '#a855f7' }} />
          📋 Domain Intelligence
        </div>
        <div className="tip-domain-grid">
          {/* Domain Age — big featured card */}
          <div className={`tip-age-card tip-age-${domainAgeCls}`}>
            <div className="tip-age-icon">
              {domainAgeCls === 'danger' ? '⚠️' : domainAgeCls === 'warn' ? '🕐' : '📅'}
            </div>
            <div className="tip-age-body">
              <div className="tip-age-value">{formatDomainAge(intel.domain_age_days)}</div>
              <div className="tip-age-label">Domain Age</div>
              {intel.domain_creation_date && (
                <div className="tip-age-date">Since {intel.domain_creation_date}</div>
              )}
            </div>
            {domainAgeCls === 'danger' && (
              <div className="tip-age-warning">New domain — high risk</div>
            )}
          </div>

          {/* Right column stat cards */}
          <div className="tip-domain-meta">

            <div className={`tip-list-card tip-list-${listStatus.cls}`}>
              <div className="tip-list-icon">{listStatus.icon}</div>
              <div className="tip-list-body">
                <div className="tip-list-status" style={{ color: listStatus.color }}>{listStatus.text}</div>
                <div className="tip-list-label">List Status</div>
              </div>
            </div>
          </div>
        </div>

        {intel.is_blacklisted && intel.blacklist_reason && (
          <div className="tip-blacklist-alert">
            <span className="tip-blacklist-icon">🚫</span>
            <span>{intel.blacklist_reason}</span>
          </div>
        )}
      </div>

      {/* ══ THREAT INDICATORS ═══════════════════════════════════════ */}
      <div className="tip-section">
        <div className="tip-section-title">
          <span className="tip-section-dot" style={{ background: '#ff4757' }} />
          ⚠️ Threat Indicators
        </div>
        <div className="tip-indicators-grid">

          {/* Typosquatting */}
          <IndicatorCard
            icon="🎭"
            title="Typosquatting"
            status={intel.typosquatting_detected ? 'DETECTED' : 'CLEAR'}
            statusClass={intel.typosquatting_detected ? 'danger' : 'safe'}
          >
            {intel.typosquatting_detected ? (
              <div className="tip-typo-alert">
                <div className="tip-typo-row">
                  <span className="tip-typo-label">Mimics</span>
                  <span className="tip-typo-value">{intel.typosquatting_target}</span>
                </div>
                <div className="tip-typo-row">
                  <span className="tip-typo-label">Edit Distance</span>
                  <span className="tip-typo-value">{intel.typosquatting_distance} char{intel.typosquatting_distance !== 1 ? 's' : ''} off</span>
                </div>
              </div>
            ) : (
              <div className="tip-clear-msg">No brand impersonation</div>
            )}
          </IndicatorCard>

          {/* Phishing */}
          <IndicatorCard
            icon="🎣"
            title="Phishing"
            status={intel.phishing_detected ? 'SIGNALS FOUND' : 'CLEAR'}
            statusClass={intel.phishing_detected ? 'danger' : 'safe'}
          >
            <SignalPills signals={intel.phishing_signals} />
          </IndicatorCard>

          {/* Malware */}
          <IndicatorCard
            icon="🦠"
            title="Malware & Virus"
            status={intel.malware_detected ? 'SIGNALS FOUND' : 'CLEAR'}
            statusClass={intel.malware_detected ? 'danger' : 'safe'}
          >
            <SignalPills signals={intel.malware_signals} />
          </IndicatorCard>

        </div>
      </div>

    </div>
  );
}
