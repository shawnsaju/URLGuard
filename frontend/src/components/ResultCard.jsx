import React, { useEffect, useState } from 'react';

/**
 * Animated circular gauge showing risk score (0–100).
 */
function RiskGauge({ score }) {
  const [animated, setAnimated] = useState(0);
  const radius = 32;
  const circumference = 2 * Math.PI * radius;

  useEffect(() => {
    const timer = setTimeout(() => setAnimated(score), 100);
    return () => clearTimeout(timer);
  }, [score]);

  const offset = circumference - (animated / 100) * circumference;
  const cls = score >= 70 ? 'malicious' : score >= 40 ? 'medium' : 'safe';

  return (
    <div className="result-risk-gauge">
      <div className="gauge-circle">
        <svg className="gauge-svg" width="80" height="80" viewBox="0 0 80 80">
          <circle className="gauge-track" cx="40" cy="40" r={radius} />
          <circle
            className={`gauge-fill ${cls}`}
            cx="40"
            cy="40"
            r={radius}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset 1s ease' }}
          />
        </svg>
        <div className="gauge-text">
          <span className={`gauge-number ${cls}`}>{score}</span>
          <span className="gauge-label">RISK</span>
        </div>
      </div>
    </div>
  );
}

/**
 * Main result display card.
 */
export default function ResultCard({ result }) {
  if (!result) return null;

  const { url, label, confidence, risk_score, features, risk_reasons = [], analysis_summary } = result;
  const isMalicious = label === 'malicious';
  const cls = isMalicious ? 'malicious' : 'safe';

  const confPercent = Math.round(confidence * 100);

  const meta = [
    {
      label: 'Confidence',
      value: `${confPercent}%`,
      className: isMalicious ? 'negative' : 'positive',
    },
    {
      label: 'HTTPS',
      value: features?.has_https ? 'Yes' : 'No',
      className: features?.has_https ? 'positive' : 'negative',
    },
    {
      label: 'URL Length',
      value: features?.url_length ?? '—',
      className: (features?.url_length ?? 0) > 100 ? 'negative' : 'neutral',
    },
  ];

  return (
    <div className={`glass-card result-card`}>
      {/* Header */}
      <div className={`result-header ${cls}`}>
        <div className={`result-icon ${cls}`}>
          {isMalicious ? '⚠️' : '✅'}
        </div>

        <div className="result-verdict">
          <div className="result-verdict-label">Verdict</div>
          <div className={`result-verdict-text ${cls}`}>
            {isMalicious ? 'Malicious URL' : 'Safe URL'}
          </div>
          <div className="result-verdict-url">{url}</div>
        </div>

        <RiskGauge score={risk_score} />
      </div>

      {/* Body */}
      <div className="result-body">
        <div className="result-meta-grid">
          {meta.map((item) => (
            <div className="meta-chip" key={item.label}>
              <div className="meta-chip-label">{item.label}</div>
              <div className={`meta-chip-value ${item.className}`}>{item.value}</div>
            </div>
          ))}
        </div>

        <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
          {analysis_summary || (isMalicious
            ? '⚠️  Our analysis detected suspicious patterns in this URL. It may be a phishing or malware distribution site. Do not visit.'
            : '✅  This URL appears to be safe based on our analysis. Always exercise caution when visiting unfamiliar sites.')}
        </p>

        {risk_reasons.length > 0 && (
          <div style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
              Key risk signals
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              {risk_reasons.map((reason, index) => (
                <span key={`${reason}-${index}`} style={{ fontSize: '0.8rem', padding: '6px 10px', borderRadius: 999, background: 'rgba(255,255,255,0.08)', color: 'var(--text-primary)' }}>
                  {reason}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
