import React, { useState } from 'react';

const FEATURE_META = {
  url_length:               { label: 'URL Length', format: (v) => `${v} chars`, flag: (v) => v > 100 ? 'flag-red' : v > 60 ? 'flag-yellow' : 'flag-green' },
  domain_length:            { label: 'Domain Length', format: (v) => `${v} chars`, flag: (v) => v > 30 ? 'flag-yellow' : 'flag-neutral' },
  path_length:              { label: 'Path Length', format: (v) => `${v} chars`, flag: () => 'flag-neutral' },
  num_dots:                 { label: 'Dot Count', format: (v) => v, flag: (v) => v > 5 ? 'flag-red' : v > 3 ? 'flag-yellow' : 'flag-green' },
  num_hyphens:              { label: 'Hyphen Count', format: (v) => v, flag: (v) => v > 3 ? 'flag-red' : v > 1 ? 'flag-yellow' : 'flag-neutral' },
  num_underscores:          { label: 'Underscore Count', format: (v) => v, flag: (v) => v > 2 ? 'flag-yellow' : 'flag-neutral' },
  num_at:                   { label: '@ Symbol Count', format: (v) => v, flag: (v) => v > 0 ? 'flag-red' : 'flag-green' },
  num_special_chars:        { label: 'Special Chars', format: (v) => v, flag: (v) => v > 6 ? 'flag-red' : v > 3 ? 'flag-yellow' : 'flag-neutral' },
  num_slashes:              { label: 'Slash Count', format: (v) => v, flag: (v) => v > 6 ? 'flag-yellow' : 'flag-neutral' },
  has_ip_address:           { label: 'IP as Domain', format: (v) => v ? 'Yes ⚠️' : 'No', flag: (v) => v ? 'flag-red' : 'flag-green' },
  has_https:                { label: 'HTTPS Protocol', format: (v) => v ? 'Yes' : 'No', flag: (v) => v ? 'flag-green' : 'flag-red' },
  num_subdomains:           { label: 'Subdomain Depth', format: (v) => v, flag: (v) => v > 3 ? 'flag-red' : v > 1 ? 'flag-yellow' : 'flag-neutral' },
  path_depth:               { label: 'Path Depth', format: (v) => v, flag: (v) => v > 5 ? 'flag-yellow' : 'flag-neutral' },
  token_entropy:            { label: 'Domain Entropy', format: (v) => parseFloat(v).toFixed(3), flag: (v) => v > 3.8 ? 'flag-red' : v > 3.2 ? 'flag-yellow' : 'flag-green' },
};

export default function FeatureBreakdown({ features }) {
  const [open, setOpen] = useState(false);

  if (!features) return null;

  return (
    <div className="glass-card feature-breakdown">
      <div
        className={`breakdown-header ${open ? 'open' : ''}`}
        onClick={() => setOpen(!open)}
        role="button"
        aria-expanded={open}
        id="feature-breakdown-toggle"
      >
        <div className="breakdown-title">
          <div className="breakdown-icon">🔬</div>
          Feature Analysis Breakdown
          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontWeight: 400 }}>
            ({Object.keys(features).length} signals)
          </span>
        </div>
        <span className={`breakdown-chevron ${open ? 'open' : ''}`}>▼</span>
      </div>

      {open && (
        <div className="breakdown-table">
          <div className="feature-grid">
            {Object.entries(features).map(([key, value]) => {
              const meta = FEATURE_META[key];
              if (!meta) return null;
              const flagClass = meta.flag(value);
              return (
                <div className="feature-row" key={key}>
                  <span className="feature-name">{meta.label}</span>
                  <span className={`feature-value ${flagClass}`}>
                    {meta.format(value)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
