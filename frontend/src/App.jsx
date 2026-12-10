
import { useState } from "react";

const API_URL = "http://localhost:8000";

function App() {
  const [file, setFile] = useState(null);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function startScan() {
    if (!file) {
      setError("Please select a ZIP project first.");
      return;
    }

    setLoading(true);
    setError("");
    setReport(null);

    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await fetch(`${API_URL}/api/scan`, {
        method: "POST",
        body: formData
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Scan failed.");
      }

      setReport(data);
    } catch (err) {
      setError(
        err.message ||
        "Unable to connect to the SecureForge backend."
      );
    } finally {
      setLoading(false);
    }
  }

  function severityClass(severity) {
    return severity.toLowerCase();
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>SecureForge</h2>
            <span>AI SECURITY PLATFORM</span>
          </div>
        </div>

        <nav>
          <a className="active" href="#dashboard">▦ Dashboard</a>
          <a href="#upload">⇧ Project Scanner</a>
          <a href="#results">◈ Vulnerabilities</a>
          <a href="#about">ⓘ About</a>
        </nav>

        <div className="sidebar-footer">
          <span className="status-dot"></span>
          Security engine ready
        </div>
      </aside>

      <main className="main-content" id="dashboard">
        <header className="topbar">
          <div>
            <span className="eyebrow">DEVELOPER SECURITY CENTER</span>
            <h1>Security Overview</h1>
          </div>
          <div className="user-badge">SF</div>
        </header>

        <section className="welcome">
          <div>
            <span className="eyebrow">SECURE DEVELOPMENT STARTS HERE</span>
            <h2>Build Smart. Scan Deep. Ship Secure.</h2>
            <p>
              Analyze source code, identify security risks and
              understand your project's vulnerabilities.
            </p>
          </div>
          <div className="shield">⬡</div>
        </section>

        <section className="upload-section" id="upload">
          <div className="section-heading">
            <div>
              <h2>Start a Security Scan</h2>
              <p>Upload your project as a ZIP archive.</p>
            </div>
            <span className="tag">STATIC ANALYSIS</span>
          </div>

          <div className="upload-box">
            <div className="upload-icon">⇧</div>
            <h3>Upload your source-code project</h3>
            <p>Supported format: ZIP · Maximum upload: 10 MB</p>

            <input
              type="file"
              accept=".zip,application/zip"
              onChange={(e) => {
                setFile(e.target.files[0] || null);
                setError("");
                setReport(null);
              }}
            />

            {file && (
              <p className="selected-file">
                Selected: {file.name}
              </p>
            )}

            <button
              className="primary-button"
              onClick={startScan}
              disabled={loading}
            >
              {loading ? "Analyzing Project..." : "Start Security Scan →"}
            </button>

            {error && <p className="error-message">{error}</p>}
          </div>
        </section>

        {report && (
          <>
            <section className="metrics">
              <div className="metric-card score-card">
                <span>SECURITY SCORE</span>
                <strong>{report.security_score}/100</strong>
                <small>{report.risk_level} risk</small>
              </div>

              <div className="metric-card">
                <span>FILES SCANNED</span>
                <strong>{report.scanned_files}</strong>
                <small>Project files inspected</small>
              </div>

              <div className="metric-card">
                <span>DEPENDENCIES</span>
                <strong>{report.dependencies_checked}</strong>
                <small>Versioned packages checked</small>
              </div>

              <div className="metric-card">
                <span>TOTAL FINDINGS</span>
                <strong>{report.total_findings}</strong>
                <small>Potential security issues</small>
              </div>
            </section>

            <section className="results-section" id="results">
              <div className="section-heading">
                <div>
                  <h2>Security Analysis Results</h2>
                  <p>{report.project_name}</p>
                </div>
                <span className="tag">{report.risk_level} RISK</span>
              </div>

              <div className="severity-grid">
                {Object.entries(report.severity_counts).map(
                  ([name, count]) => (
                    <div className="severity-card" key={name}>
                      <span>{name}</span>
                      <strong>{count}</strong>
                    </div>
                  )
                )}
              </div>

              <h3 className="findings-title">Detected Findings</h3>

              {report.findings.length === 0 ? (
                <div className="empty-state">
                  <span>✓</span>
                  <h3>No findings detected</h3>
                  <p>
                    No issues were identified by the enabled checks.
                    This does not guarantee that the project is secure.
                  </p>
                </div>
              ) : (
                <div className="findings-list">
                  {report.findings.map((item, index) => (
                    <article className="finding" key={index}>
                      <div className="finding-top">
                        <h3>{item.title}</h3>
                        <span
                          className={`severity ${severityClass(item.severity)}`}
                        >
                          {item.severity}
                        </span>
                      </div>

                      <p className="finding-file">
                        {item.file} · Line {item.line || "N/A"}
                      </p>

                      <p>{item.description}</p>

                      <div className="recommendation">
                        <strong>Recommended action</strong>
                        <p>{item.recommendation}</p>
                      </div>
                    </article>
                  ))}
                </div>
              )}

              <p className="disclaimer">{report.disclaimer}</p>
            </section>
          </>
        )}

        <section className="about-section" id="about">
          <h2>Why SecureForge AI?</h2>
          <div className="about-grid">
            <div>
              <span>01</span>
              <h3>Detect</h3>
              <p>Identify potential code and dependency risks.</p>
            </div>
            <div>
              <span>02</span>
              <h3>Understand</h3>
              <p>Review clear explanations of security findings.</p>
            </div>
            <div>
              <span>03</span>
              <h3>Improve</h3>
              <p>Use actionable recommendations to improve security.</p>
            </div>
          </div>
        </section>

        <footer>
          SecureForge AI · Hackathon MVP · Build Smart. Scan Deep. Ship Secure.
        </footer>
      </main>
    </div>
  );
}

export default App;
