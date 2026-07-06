import React from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import Navbar from './components/Navbar';
import URLScanner from './components/URLScanner';
import ScanHistory from './components/ScanHistory';

function ScannerPage() {
  return (
    <div className="container page">
      {/* Hero */}
      <div className="hero">
        <div className="hero-eyebrow">
          <span className="dot" />
          AI-Powered Threat Detection
        </div>

        <h1 className="hero-title">
          Detect <span className="gradient-text">Malicious URLs</span>
          <br />Before You Click
        </h1>

        <p className="hero-subtitle">
          Powered by Logistic Regression ML trained on URL structure, entropy,
          and token patterns — not blacklists. Instant analysis in milliseconds.
        </p>
      </div>

      {/* Scanner */}
      <URLScanner />


    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <Navbar />
      <Routes>
        <Route path="/" element={<ScannerPage />} />
        <Route path="/history" element={<ScanHistory />} />
      </Routes>
    </BrowserRouter>
  );
}
