import React, { useState, useCallback } from 'react';
import { checkURL } from '../services/api';
import ResultCard from './ResultCard';
import FeatureBreakdown from './FeatureBreakdown';
import ThreatIntelPanel from './ThreatIntelPanel';

const EXAMPLE_URLS = [
  { label: '✅ GitHub', url: 'https://github.com' },
  { label: '🔴 Phishing', url: 'http://paypal-secure-verify.xyz/login?token=abc' },
  { label: '🔴 IP-based', url: 'http://192.168.1.5/admin/login.php' },
  { label: '✅ Google', url: 'https://google.com' },
];

function SkeletonLine({ width = '100%', height = 14, style = {} }) {
  return (
    <div
      className="skeleton-line"
      style={{ width, height, borderRadius: 6, ...style }}
    />
  );
}

function SkeletonPlaceholder() {
  return (
    <>
      {/* Skeleton: ResultCard */}
      <div className="glass-card result-card skeleton-card">
        <div style={{ padding: '28px 32px', display: 'flex', alignItems: 'center', gap: 20 }}>
          <div className="skeleton-line" style={{ width: 52, height: 52, borderRadius: '50%', flexShrink: 0 }} />
          <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <SkeletonLine width="40%" height={12} />
            <SkeletonLine width="60%" height={20} />
            <SkeletonLine width="30%" height={10} />
          </div>
          <div className="skeleton-line" style={{ width: 72, height: 72, borderRadius: '50%', flexShrink: 0 }} />
        </div>
        <div style={{ padding: '20px 32px', display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          {[80, 70, 90, 75, 65].map((w, i) => (
            <SkeletonLine key={i} width={w} height={32} style={{ borderRadius: 20 }} />
          ))}
        </div>
        <div style={{ padding: '16px 32px 28px' }}>
          <SkeletonLine width="100%" height={12} />
          <SkeletonLine width="85%" height={12} style={{ marginTop: 8 }} />
        </div>
      </div>

      {/* Skeleton: ThreatIntelPanel */}
      <div className="glass-card tip-panel skeleton-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <SkeletonLine width={200} height={18} />
          <SkeletonLine width={120} height={26} style={{ borderRadius: 20 }} />
        </div>
        <SkeletonLine width="100%" height={10} style={{ marginBottom: 24 }} />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginBottom: 20 }}>
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="skeleton-line" style={{ height: 80, borderRadius: 10 }} />
          ))}
        </div>
        <SkeletonLine width="40%" height={14} style={{ marginBottom: 12 }} />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
          {[1, 2, 3].map((i) => (
            <div key={i} className="skeleton-line" style={{ height: 90, borderRadius: 10 }} />
          ))}
        </div>
      </div>

      {/* Skeleton: FeatureBreakdown */}
      <div className="glass-card feature-breakdown skeleton-card">
        <div style={{ padding: '20px 24px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <SkeletonLine width={180} height={14} />
          <SkeletonLine width={24} height={14} />
        </div>
      </div>
    </>
  );
}

/* Scanning card — same outer shell as IdlePlaceholder so height stays identical */
function ScanningCard() {
  return (
    <div className="idle-placeholder glass-card">
      <div className="idle-placeholder-inner">
        <div className="scan-radar" style={{ margin: '0 auto 24px' }}>
          <div className="scan-radar-ring" />
          <div className="scan-radar-ring" />
          <div className="scan-radar-ring" />
          <div className="scan-radar-center" />
        </div>
        <div className="idle-title">Analyzing URL<span className="dots" /></div>
        <div className="idle-subtitle">
          Extracting features, running ML model and gathering threat intelligence...
        </div>
        <div className="idle-feature-row">
          <div className="idle-feature scanning-step">
            <span className="idle-feature-icon">🤖</span>
            <span>ML Classification</span>
          </div>
          <div className="idle-feature scanning-step">
            <span className="idle-feature-icon">🌐</span>
            <span>DNS Resolution</span>
          </div>
          <div className="idle-feature scanning-step">
            <span className="idle-feature-icon">📋</span>
            <span>WHOIS Lookup</span>
          </div>
          <div className="idle-feature scanning-step">
            <span className="idle-feature-icon">🎭</span>
            <span>Typosquat Detection</span>
          </div>
        </div>
      </div>
    </div>
  );
}

function IdlePlaceholder() {
  return (
    <div className="idle-placeholder glass-card">
      <div className="idle-placeholder-inner">
        <div className="idle-icon-ring">
          <span className="idle-icon">🛡️</span>
        </div>
        <div className="idle-title">Ready to Analyze</div>
        <div className="idle-subtitle">
          Enter any URL above and click <strong>⚡ Analyze</strong> to run a full
          ML + threat intelligence scan.
        </div>
        <div className="idle-feature-row">
          <div className="idle-feature">
            <span className="idle-feature-icon">🤖</span>
            <span>ML Classification</span>
          </div>
          <div className="idle-feature">
            <span className="idle-feature-icon">🌐</span>
            <span>DNS Resolution</span>
          </div>
          <div className="idle-feature">
            <span className="idle-feature-icon">📋</span>
            <span>WHOIS Lookup</span>
          </div>
          <div className="idle-feature">
            <span className="idle-feature-icon">🎭</span>
            <span>Typosquat Detection</span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function URLScanner({ onScanComplete }) {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const handleScan = useCallback(async (targetUrl) => {
    const scanUrl = targetUrl || url;
    if (!scanUrl.trim()) {
      setError('Please enter a URL to scan.');
      return;
    }

    setError('');
    setResult(null);
    setLoading(true);

    try {
      const data = await checkURL(scanUrl.trim());
      setResult(data);
      if (onScanComplete) onScanComplete(data);
    } catch (err) {
      const msg = err.response?.data?.error || err.message || 'Scan failed. Is the backend running?';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, [url, onScanComplete]);

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') handleScan();
  };

  const handleExampleClick = (exampleUrl) => {
    setUrl(exampleUrl);
    setResult(null);
    setError('');
  };

  return (
    <>
      {/* Scanner Card — size never changes regardless of state */}
      <div className="glass-card scanner-card">
        <label className="scanner-label" htmlFor="url-input">
          🔗 Enter URL to Analyze
        </label>

        <div className="scanner-input-group">
          <input
            id="url-input"
            type="text"
            className={`scanner-input ${error ? 'error-state' : ''}`}
            placeholder="https://example.com/path?param=value"
            value={url}
            onChange={(e) => { setUrl(e.target.value); setError(''); }}
            onKeyDown={handleKeyDown}
            disabled={loading}
            autoComplete="off"
            spellCheck="false"
          />
          <button
            id="scan-button"
            className="btn-scan"
            onClick={() => handleScan()}
            disabled={loading}
          >
            {loading ? (
              <>
                <span className="spinner" />
                Scanning...
              </>
            ) : (
              <>⚡ Analyze</>
            )}
          </button>
        </div>

        {/* Error */}
        {error && (
          <div className="input-error">
            <span>⚠️</span> {error}
          </div>
        )}

        {/* Quick Examples */}
        <div className="quick-examples">
          <span className="quick-label">Try:</span>
          {EXAMPLE_URLS.map((ex) => (
            <button
              key={ex.url}
              className="example-chip"
              onClick={() => handleExampleClick(ex.url)}
              title={ex.url}
            >
              {ex.label}
            </button>
          ))}
        </div>
      </div>

      {/* Below the scanner card — always one of these three states */}

      {/* State 1 — idle: show ready placeholder */}
      {!loading && !result && <IdlePlaceholder />}

      {/* State 2 — scanning: scanning card (same size as idle) + skeleton result panels */}
      {loading && (
        <>
          <ScanningCard />
          <SkeletonPlaceholder />
        </>
      )}

      {/* State 3 — done: real result panels */}
      {!loading && result && (
        <>
          <ResultCard result={result} />
          <ThreatIntelPanel intel={result.threat_intel} />
          <FeatureBreakdown features={result.features} />
        </>
      )}
    </>
  );
}
