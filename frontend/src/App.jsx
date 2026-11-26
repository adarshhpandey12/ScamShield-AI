import { useCallback, useEffect, useState } from "react";
import "./App.css";

const API = "https://scamshield-ai-svtw.onrender.com";
const TOKEN_KEY = "scamshield_token";
const USER_KEY = "scamshield_user";

function App() {
  const [page, setPage] = useState("dashboard");
  const [backendStatus, setBackendStatus] = useState("connecting");
  const [databaseStatus, setDatabaseStatus] = useState("checking");
  const [activeScanner, setActiveScanner] = useState("url");

  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_KEY) || "");
  const [user, setUser] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem(USER_KEY) || "null");
    } catch {
      return null;
    }
  });

  const [authReady, setAuthReady] = useState(false);
  const [authMode, setAuthMode] = useState("login");
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authSuccess, setAuthSuccess] = useState("");
  const [fullName, setFullName] = useState("");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [url, setUrl] = useState("");
  const [message, setMessage] = useState("");
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [transcript, setTranscript] = useState("");

  const [scanResult, setScanResult] = useState(null);
  const [scanMessage, setScanMessage] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [scanHistory, setScanHistory] = useState([]);

  const [stats, setStats] = useState({
    total_scans: 0,
    safe_scans: 0,
    medium_scans: 0,
    high_scans: 0,
    scans_by_type: {},
  });

  // Common authorization headers for protected API routes.
  const authHeaders = useCallback(
    (extra = {}) => ({
      ...extra,
      Authorization: `Bearer ${token}`,
    }),
    [token]
  );


// Check whether the Python backend is running.
const checkBackend = useCallback(async () => {
  try {
    const response = await fetch(`${API}/health`);

    if (!response.ok) {
      throw new Error("Backend offline");
    }

    const data = await response.json();

    setBackendStatus(
      data.status === "healthy" ? "online" : "offline"
    );

    setDatabaseStatus(
  data.database === "connected" ? "active" : "offline"
);
  } catch {
    setBackendStatus("offline");
    setDatabaseStatus("offline");
  }
}, []);


  // Load dashboard statistics and scan history.
  const loadDashboard = useCallback(async () => {
    if (!token) return;

    try {
      const [statsResponse, historyResponse] = await Promise.all([
        fetch(`${API}/stats`, {
          headers: authHeaders(),
        }),

        fetch(`${API}/history?limit=50&offset=0`, {
          headers: authHeaders(),
        }),
      ]);

      if (
        statsResponse.status === 401 ||
        historyResponse.status === 401
      ) {
        handleSessionExpired();
        return;
      }

      if (!statsResponse.ok || !historyResponse.ok) {
        throw new Error(
          `Dashboard request failed (stats: ${statsResponse.status}, history: ${historyResponse.status}).`
        );
      }

      const statsData = await statsResponse.json();
      const historyData = await historyResponse.json();

      // Convert backend statistics into the format used by the frontend.
      const safeScans = Number(
        statsData.low_risk ??
          statsData.safe_scans ??
          statsData.low_scans ??
          0
      );

      const mediumScans = Number(
        statsData.medium_risk ??
          statsData.medium_scans ??
          0
      );

      const highScans = Number(
        statsData.high_risk ??
          statsData.high_scans ??
          statsData.threats_detected ??
          0
      );

      const scanTypes =
        statsData.scan_types ??
        statsData.scans_by_type ??
        statsData.scans_per_type ??
        {};

      const totalScans = Number(
        statsData.total_scans ??
          statsData.total ??
          (safeScans + mediumScans + highScans)
      );

      setStats({
        total_scans: totalScans,
        safe_scans: safeScans,
        medium_scans: mediumScans,
        high_scans: highScans,
        scans_by_type:
          scanTypes && typeof scanTypes === "object"
            ? scanTypes
            : {},
      });

      // Handle different possible history response formats.
      const history = Array.isArray(historyData)
        ? historyData
        : historyData.history ??
          historyData.items ??
          historyData.records ??
          historyData.scans ??
          [];

      setScanHistory(
        Array.isArray(history) ? history : []
      );

     setDatabaseStatus("offline");
    } catch (error) {
      console.error("Dashboard loading error:", error);
      setDatabaseStatus("offline");
    }
  }, [token, authHeaders]);

  // Clear expired login session.
  const handleSessionExpired = () => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);

    setToken("");
    setUser(null);
    setScanHistory([]);

    setStats({
      total_scans: 0,
      safe_scans: 0,
      medium_scans: 0,
      high_scans: 0,
      scans_by_type: {},
    });

    setAuthError(
      "Your session has expired. Please log in again."
    );

    setAuthMode("login");
  };

  // Verify an existing saved session before opening the dashboard.
  useEffect(() => {
    let cancelled = false;

    const initialize = async () => {
      checkBackend();

      const savedToken = localStorage.getItem(TOKEN_KEY);

      if (!savedToken) {
        if (!cancelled) {
          setToken("");
          setUser(null);
          setAuthReady(true);
        }

        return;
      }

      try {
        const response = await fetch(`${API}/auth/me`, {
          headers: {
            Authorization: `Bearer ${savedToken}`,
          },
        });

        if (!response.ok) {
          throw new Error("Invalid session");
        }

        const data = await response.json();
        const currentUser = data.user || data;

        if (!cancelled) {
          setToken(savedToken);
          setUser(currentUser);

          localStorage.setItem(
            USER_KEY,
            JSON.stringify(currentUser)
          );
        }
      } catch {
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem(USER_KEY);

        if (!cancelled) {
          setToken("");
          setUser(null);
        }
      } finally {
        if (!cancelled) {
          setAuthReady(true);
        }
      }
    };

    initialize();

    const interval = setInterval(checkBackend, 10000);

    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [checkBackend]);

  // Load dashboard after successful authentication.
  useEffect(() => {
    if (authReady && token && user) {
      loadDashboard();
    }
  }, [authReady, token, user, loadDashboard]);

  // Reset authentication form fields.
  const resetAuthFields = () => {
    setFullName("");
    setAuthEmail("");
    setAuthPassword("");
    setConfirmPassword("");
    setShowPassword(false);
  };

  // Login and signup handler.
  const handleAuthSubmit = async (e) => {
    e.preventDefault();

    setAuthError("");
    setAuthSuccess("");

    if (authMode === "signup") {
      if (fullName.trim().length < 2) {
        setAuthError("Please enter your full name.");
        return;
      }

      if (authPassword.length < 8) {
        setAuthError(
          "Password must contain at least 8 characters."
        );
        return;
      }

      if (authPassword !== confirmPassword) {
        setAuthError("Passwords do not match.");
        return;
      }
    }

    setAuthLoading(true);

    try {
      const endpoint =
        authMode === "signup"
          ? "/auth/signup"
          : "/auth/login";

      const payload =
        authMode === "signup"
          ? {
              full_name: fullName.trim(),
              email: authEmail.trim(),
              password: authPassword,
            }
          : {
              email: authEmail.trim(),
              password: authPassword,
            };

      const response = await fetch(`${API}${endpoint}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });

      const data = await response.json();

      if (!response.ok) {
        const detail =
          typeof data.detail === "string"
            ? data.detail
            : "Authentication failed. Please check your details.";

        throw new Error(detail);
      }

      if (!data.access_token || !data.user) {
        throw new Error(
          "The server returned an unexpected response."
        );
      }

      localStorage.setItem(
        TOKEN_KEY,
        data.access_token
      );

      localStorage.setItem(
        USER_KEY,
        JSON.stringify(data.user)
      );

      setToken(data.access_token);
      setUser(data.user);
      setPage("dashboard");
      setScanResult(null);
      setAuthError("");
      setAuthSuccess("");

      resetAuthFields();
    } catch (error) {
      setAuthError(
        error.message || "Unable to connect to the server."
      );
    } finally {
      setAuthLoading(false);
    }
  };

  // Logout handler.
  const handleLogout = async () => {
    try {
      if (token) {
        await fetch(`${API}/auth/logout`, {
          method: "POST",
          headers: authHeaders(),
        });
      }
    } catch (error) {
      console.error("Logout request failed:", error);
    } finally {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(USER_KEY);

      setToken("");
      setUser(null);
      setPage("dashboard");
      setScanHistory([]);
      setScanResult(null);
      setScanMessage("");

      setStats({
        total_scans: 0,
        safe_scans: 0,
        medium_scans: 0,
        high_scans: 0,
        scans_by_type: {},
      });

      setAuthMode("login");
      setAuthError("");
      setAuthSuccess(
        "You have been logged out successfully."
      );

      resetAuthFields();
    }
  };

  // Scanner endpoint configuration.
  const scanners = {
    url: {
      endpoint: "/scan",
      title: "URL Scanner",
      description:
        "Check suspicious links for phishing and scam indicators.",
      payload: () => ({
        url: url.trim(),
      }),
      valid: () => !!url.trim(),
      emptyError: "Please enter a URL first.",
    },

    message: {
      endpoint: "/scan-message",
      title: "SMS Scanner",
      description:
        "Analyze suspicious SMS and WhatsApp messages.",
      payload: () => ({
        message: message.trim(),
      }),
      valid: () => !!message.trim(),
      emptyError: "Please enter a message first.",
    },

    email: {
      endpoint: "/scan-email",
      title: "Email Scanner",
      description:
        "Analyze email sender, subject and content.",
      payload: () => ({
        sender: sender.trim(),
        subject: subject.trim(),
        body: emailBody.trim(),
      }),
      valid: () =>
        !!sender.trim() &&
        !!subject.trim() &&
        !!emailBody.trim(),
      emptyError:
        "Please fill in sender, subject and email body.",
    },

    call: {
      endpoint: "/scan-call",
      title: "Call Scanner",
      description:
        "Analyze suspicious call transcripts for scam indicators.",
      payload: () => ({
        transcript: transcript.trim(),
      }),
      valid: () => !!transcript.trim(),
      emptyError:
        "Please enter a call transcript first.",
    },
  };

  // Scanner page headings and icons.
  const scannerConfig = {
    url: {
      title: "Scan a suspicious URL",
      description:
        "Check a link for potential phishing and scam indicators.",
      icon: "⌕",
    },

    message: {
      title: "Scan an SMS or WhatsApp message",
      description:
        "Identify suspicious messages, payment requests and OTP scams.",
      icon: "✉",
    },

    email: {
      title: "Scan a suspicious email",
      description:
        "Check email sender, subject and body for phishing indicators.",
      icon: "✉",
    },

    call: {
      title: "Scan a suspicious call",
      description:
        "Analyze call conversations for possible fraud.",
      icon: "☎",
    },
  };

  // Switch between scanner types.
  const handleScannerChange = (scanner) => {
    setActiveScanner(scanner);
    setPage("scanner");
    setScanResult(null);
    setScanMessage("");
  };

  // Navigate between application pages.
  const navigateTo = (destination) => {
    setPage(destination);
    setScanMessage("");
  };

  // Perform scan.
  const handleScan = async (e) => {
    e.preventDefault();

    const config = scanners[activeScanner];

    if (!config.valid()) {
      setScanMessage(config.emptyError);
      return;
    }

    setIsScanning(true);
    setScanMessage("");
    setScanResult(null);

    try {
      const response = await fetch(
        `${API}${config.endpoint}`,
        {
          method: "POST",
          headers: authHeaders({
            "Content-Type": "application/json",
          }),
          body: JSON.stringify(config.payload()),
        }
      );

      const data = await response.json();

      if (response.status === 401) {
        handleSessionExpired();

        throw new Error(
          "Session expired. Please log in again."
        );
      }

      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string"
            ? data.detail
            : "Unable to complete the scan."
        );
      }

      setScanResult(data);
      setScanMessage("Scan completed successfully!");

      // Refresh dashboard statistics and history after scan.
      await loadDashboard();
    } catch (error) {
      setScanMessage(
        error.message || "Backend connection failed."
      );
    } finally {
      setIsScanning(false);
    }
  };

  // Delete one scan record.
  const handleDeleteScan = async (id) => {
    if (
      !window.confirm(
        "Are you sure you want to delete this scan?"
      )
    ) {
      return;
    }

    setIsDeleting(true);

    try {
      const response = await fetch(
        `${API}/history/${id}`,
        {
          method: "DELETE",
          headers: authHeaders(),
        }
      );

      if (response.status === 401) {
        handleSessionExpired();

        throw new Error(
          "Session expired. Please log in again."
        );
      }

      if (!response.ok) {
        throw new Error("Unable to delete scan.");
      }

      await loadDashboard();
    } catch (error) {
      alert(error.message);
    } finally {
      setIsDeleting(false);
    }
  };

  // Delete all scan history.
  const handleClearHistory = async () => {
    if (
      scanHistory.length === 0 ||
      !window.confirm(
        "Delete ALL scan history permanently?"
      )
    ) {
      return;
    }

    setIsDeleting(true);

    try {
      const response = await fetch(`${API}/history`, {
        method: "DELETE",
        headers: authHeaders(),
      });

      if (response.status === 401) {
        handleSessionExpired();

        throw new Error(
          "Session expired. Please log in again."
        );
      }

      if (!response.ok) {
        throw new Error("Unable to clear history.");
      }

      await loadDashboard();
    } catch (error) {
      alert(error.message);
    } finally {
      setIsDeleting(false);
    }
  };

  // Risk-level colors.
  const riskColor = (risk) =>
    risk === "High"
      ? "#ff6464"
      : risk === "Medium"
      ? "#e5a33b"
      : "#36c98f";

  // Get the scanned input from a history record.
  const getHistoryTarget = (item) => {
    const input = item.input_data || {};

    return (
      input.url ||
      input.message ||
      input.sender ||
      input.transcript ||
      "Scan record"
    );
  };

  // Convert backend scan type into readable labels.
  const getHistoryType = (type) => {
    const types = {
      URL: "URL",
      MESSAGE: "SMS",
      EMAIL: "EMAIL",
      CALL: "CALL",
    };

    return types[type] || type || "SCAN";
  };

  // Format scan date.
  const formatDate = (date) =>
    date ? new Date(date).toLocaleString() : "Recently";

  const displayName =
    user?.full_name ||
    user?.name ||
    user?.email ||
    "User";

  const userInitial = displayName.charAt(0).toUpperCase();

  // Scanner component.
  const renderScanner = () => (
    <section className="scanner-section">
      <div className="section-heading">
        <div>
          <span className="eyebrow">
            INTELLIGENT ANALYSIS
          </span>

          <h2>{scannerConfig[activeScanner].title}</h2>

          <p>
            {scannerConfig[activeScanner].description}
          </p>
        </div>

        <div className="scanner-icon">
          {scannerConfig[activeScanner].icon}
        </div>
      </div>

      <div className="scanner-tabs">
        {Object.entries({
          url: "⌕ URL",
          message: "✉ SMS / WhatsApp",
          email: "✉ Email",
          call: "☎ Call",
        }).map(([key, label]) => (
          <button
            key={key}
            className={
              activeScanner === key ? "tab-active" : ""
            }
            onClick={() => handleScannerChange(key)}
            type="button"
          >
            {label}
          </button>
        ))}
      </div>

      <form
        className="scan-form scanner-input-form"
        onSubmit={handleScan}
      >
        {activeScanner === "url" && (
          <div className="url-input-wrap">
            <span>↗</span>

            <input
              type="text"
              placeholder="https://example.com"
              value={url}
              onChange={(e) => {
                setUrl(e.target.value);
                setScanMessage("");
                setScanResult(null);
              }}
            />
          </div>
        )}

        {activeScanner === "message" && (
          <textarea
            className="scanner-textarea"
            placeholder="Paste your suspicious SMS or WhatsApp message here..."
            value={message}
            onChange={(e) => {
              setMessage(e.target.value);
              setScanMessage("");
              setScanResult(null);
            }}
          />
        )}

        {activeScanner === "email" && (
          <div className="email-fields">
            <input
              type="email"
              placeholder="Sender email (example@gmail.com)"
              value={sender}
              onChange={(e) => {
                setSender(e.target.value);
                setScanMessage("");
                setScanResult(null);
              }}
            />

            <input
              type="text"
              placeholder="Email subject"
              value={subject}
              onChange={(e) => {
                setSubject(e.target.value);
                setScanMessage("");
                setScanResult(null);
              }}
            />

            <textarea
              className="scanner-textarea"
              placeholder="Paste the complete email body here..."
              value={emailBody}
              onChange={(e) => {
                setEmailBody(e.target.value);
                setScanMessage("");
                setScanResult(null);
              }}
            />
          </div>
        )}

        {activeScanner === "call" && (
          <textarea
            className="scanner-textarea"
            placeholder="Paste the suspicious call conversation or transcript here..."
            value={transcript}
            onChange={(e) => {
              setTranscript(e.target.value);
              setScanMessage("");
              setScanResult(null);
            }}
          />
        )}

        <button type="submit" disabled={isScanning}>
          {isScanning ? "Analyzing..." : "Scan Now"}
          <span>→</span>
        </button>
      </form>

      {scanMessage && (
        <div className="scan-message" role="status">
          {scanMessage}
        </div>
      )}

      {scanResult && (
        <div className="panel result-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">SCAN REPORT</span>
              <h3>Security Analysis Result</h3>
            </div>

            <span className="healthy-label">
              ● SCAN COMPLETE
            </span>
          </div>

          <div className="result-score">
            <div>
              <span className="eyebrow">RISK SCORE</span>

              <h2
                style={{
                  color: riskColor(scanResult.risk_level),
                }}
              >
                {scanResult.risk_score}/100
              </h2>
            </div>

            <div>
              <span className="eyebrow">RISK LEVEL</span>

              <h2
                style={{
                  color: riskColor(scanResult.risk_level),
                }}
              >
                {scanResult.risk_level}
              </h2>
            </div>
          </div>

          <div className="result-details">
            {activeScanner === "url" && (
              <p>
                <strong>URL:</strong> {scanResult.url}
              </p>
            )}

            {activeScanner === "message" && (
              <p className="break-text">
                <strong>Message:</strong> {scanResult.message}
              </p>
            )}

            {activeScanner === "email" && (
              <>
                <p>
                  <strong>Sender:</strong> {scanResult.sender}
                </p>

                <p>
                  <strong>Subject:</strong> {scanResult.subject}
                </p>
              </>
            )}

            {activeScanner === "call" && (
              <p className="break-text">
                <strong>Transcript:</strong>{" "}
                {scanResult.transcript}
              </p>
            )}

            <h3>Verdict</h3>
            <p>{scanResult.verdict}</p>

            <h3>Detection Reasons</h3>

            {scanResult.reasons?.length > 0 ? (
              <ul>
                {scanResult.reasons.map((reason, index) => (
                  <li key={index}>{reason}</li>
                ))}
              </ul>
            ) : (
              <p>No reasons provided.</p>
            )}

            <p className="result-method">
              Detection: {scanResult.detection_method}
            </p>

            <p className="result-disclaimer">
              {scanResult.disclaimer}
            </p>
          </div>
        </div>
      )}

      <div className="scanner-note">
        <span>ⓘ</span> Never share OTPs, passwords or banking credentials.
      </div>
    </section>
  );

  // Dashboard statistics cards.
  const renderStats = () => (
    <section className="stats-grid">
      <div className="stat-card">
        <div className="stat-top">
          <span>Total Scans</span>
          <span className="stat-icon blue">⌕</span>
        </div>

        <h2>{stats.total_scans}</h2>
        <p>All recorded scans</p>
      </div>

      <div className="stat-card">
        <div className="stat-top">
          <span>Threats Detected</span>
          <span className="stat-icon red">⚠</span>
        </div>

        <h2>{stats.high_scans}</h2>
        <p>High-risk scans</p>
      </div>

      <div className="stat-card">
        <div className="stat-top">
          <span>Low Risk Scans</span>
          <span className="stat-icon green">✓</span>
        </div>

        <h2>{stats.safe_scans}</h2>
        <p>Low-risk results</p>
      </div>

      <div className="stat-card">
        <div className="stat-top">
          <span>Protection Status</span>
          <span className="stat-icon purple">⬡</span>
        </div>

        <h2 className="active-status">
          {backendStatus === "online" ? "Active" : "Offline"}
        </h2>

        <p>Application status</p>
      </div>
    </section>
  );

  // Recent activity section.
  const renderRecentActivity = () => (
    <div className="panel">
      <div className="panel-heading">
        <div>
          <h3>Recent Activity</h3>
          <p>Your latest security scans</p>
        </div>

        <button
          className="view-all"
          onClick={() => navigateTo("history")}
          type="button"
        >
          View All →
        </button>
      </div>

      {scanHistory.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">◷</div>
          <strong>No scans yet</strong>
          <p>Your scan history will appear here.</p>
        </div>
      ) : (
        scanHistory.slice(0, 5).map((item) => (
          <div className="system-row" key={item.id}>
            <div className="history-info">
              <strong>
                {getHistoryType(item.scan_type)} SCAN
              </strong>

              <p>{getHistoryTarget(item)}</p>

              <small>{formatDate(item.created_at)}</small>
            </div>

            <strong
              style={{
                color: riskColor(item.risk_level),
              }}
            >
              {item.risk_level} · {item.risk_score}
            </strong>
          </div>
        ))
      )}
    </div>
  );

  // Application and database status section.
  const renderSystemStatus = () => (
    <div className="panel system-panel">
      <div className="panel-heading">
        <div>
          <h3>System Status</h3>
          <p>Application health</p>
        </div>

        <span className="healthy-label">● LIVE</span>
      </div>

      <div className="system-row">
        <span>Frontend</span>
        <strong className="healthy-label">
          ● Operational
        </strong>
      </div>

      <div className="system-row">
        <span>Python Backend</span>

        <strong
          className={
            backendStatus === "online"
              ? "healthy-label"
              : "offline-label"
          }
        >
          ● {backendStatus}
        </strong>
      </div>

      <div className="system-row">
        <span>Detection Engine</span>
        <strong className="healthy-label">
          ● Operational
        </strong>
      </div>

      
<div className="system-row">
  <span>SQLite Database</span>

  <strong
    className={
      databaseStatus === "active"
        ? "healthy-label"
        : "offline-label"
    }
  >
    ● {databaseStatus === "active" ? "online" : databaseStatus}
  </strong>
</div>

      <div className="system-row">
        <span>Medium Risk Scans</span>
        <strong>{stats.medium_scans}</strong>
      </div>
    </div>
  );

  // Main dashboard.
  const renderDashboard = () => (
    <>
      <section className="page-heading">
        <div>
          <span className="eyebrow">SECURITY OVERVIEW</span>

          <h1>
            Good to see you,{" "}
            <span>{displayName.split(" ")[0]}.</span>
          </h1>

          <p>
            Monitor suspicious links, messages and emails.
          </p>
        </div>

        <div className="live-badge">
          <span></span> SYSTEM MONITORING
        </div>
      </section>

      {renderStats()}

      {renderScanner()}

      <section className="bottom-grid">
        {renderRecentActivity()}
        {renderSystemStatus()}
      </section>
    </>
  );

  // Scan history page.
  const renderHistory = () => (
    <>
      <section className="page-heading">
        <div>
          <span className="eyebrow">SECURITY RECORDS</span>

          <h1>
            Scan <span>History.</span>
          </h1>

          <p>
            View and manage all your previously recorded scans.
          </p>
        </div>

        <button
          type="button"
          disabled={isDeleting || scanHistory.length === 0}
          onClick={handleClearHistory}
          style={{
            padding: "12px 18px",
            borderRadius: "8px",
            border: "1px solid #a94c4c",
            background: "transparent",
            color: "#ff7777",
            cursor: "pointer",
            opacity: scanHistory.length === 0 ? 0.5 : 1,
          }}
        >
          {isDeleting ? "Please wait..." : "Clear All History"}
        </button>
      </section>

      {renderStats()}

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>All Scan Records</h3>
            <p>
              {scanHistory.length} records loaded from database
            </p>
          </div>

          <button
            className="view-all"
            type="button"
            onClick={loadDashboard}
          >
            ↻ Refresh
          </button>
        </div>

        {scanHistory.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">◷</div>
            <strong>No scan history found</strong>
            <p>Your saved scans will appear here.</p>
          </div>
        ) : (
          scanHistory.map((item) => (
            <div
              className="system-row"
              key={item.id}
              style={{
                gap: "12px",
                alignItems: "center",
              }}
            >
              <div
                className="history-info"
                style={{
                  flex: 1,
                  minWidth: 0,
                }}
              >
                <strong>
                  {getHistoryType(item.scan_type)} SCAN
                </strong>

                <p style={{ overflowWrap: "anywhere" }}>
                  {getHistoryTarget(item)}
                </p>

                <small>{formatDate(item.created_at)}</small>

                <p>{item.verdict}</p>
              </div>

              <div
                style={{
                  textAlign: "right",
                  flexShrink: 0,
                }}
              >
                <strong
                  style={{
                    color: riskColor(item.risk_level),
                  }}
                >
                  {item.risk_level}
                </strong>

                <p>{item.risk_score}/100</p>

                <button
                  type="button"
                  disabled={isDeleting}
                  onClick={() => handleDeleteScan(item.id)}
                  style={{
                    padding: "7px 12px",
                    borderRadius: "6px",
                    border: "1px solid #a94c4c",
                    background: "transparent",
                    color: "#ff7777",
                    cursor: "pointer",
                    marginTop: "5px",
                  }}
                >
                  Delete
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </>
  );

  // Analytics page.
  const renderAnalytics = () => {
    const scanTypes = stats.scans_by_type || {};

    const typeNames = {
      URL: "URL Scans",
      MESSAGE: "SMS Scans",
      EMAIL: "Email Scans",
      CALL: "Call Scans",
    };

    return (
      <>
        <section className="page-heading">
          <div>
            <span className="eyebrow">DATA INSIGHTS</span>

            <h1>
              Scan <span>Analytics.</span>
            </h1>

            <p>
              Understand your security scanning activity.
            </p>
          </div>
        </section>

        {renderStats()}

        <section className="bottom-grid">
          <div className="panel">
            <div className="panel-heading">
              <div>
                <h3>Scans by Type</h3>
                <p>Breakdown of recorded scans</p>
              </div>
            </div>

            {Object.keys(scanTypes).length === 0 ? (
              <div className="empty-state">
                <div className="empty-icon">▥</div>
                <strong>No analytics available</strong>
                <p>
                  Scan data will appear here after your first scan.
                </p>
              </div>
            ) : (
              Object.entries(scanTypes).map(([type, count]) => (
                <div className="system-row" key={type}>
                  <span>{typeNames[type] || type}</span>
                  <strong>{count}</strong>
                </div>
              ))
            )}
          </div>

          <div className="panel">
            <div className="panel-heading">
              <div>
                <h3>Risk Distribution</h3>
                <p>Breakdown by risk level</p>
              </div>
            </div>

            <div className="system-row">
              <span>Low Risk</span>
              <strong style={{ color: "#36c98f" }}>
                {stats.safe_scans}
              </strong>
            </div>

            <div className="system-row">
              <span>Medium Risk</span>
              <strong style={{ color: "#e5a33b" }}>
                {stats.medium_scans}
              </strong>
            </div>

            <div className="system-row">
              <span>High Risk</span>
              <strong style={{ color: "#ff6464" }}>
                {stats.high_scans}
              </strong>
            </div>

            <div className="system-row">
              <span>Total Scans</span>
              <strong>{stats.total_scans}</strong>
            </div>
          </div>
        </section>
      </>
    );
  };

  // Login and signup screen.
  const renderAuth = () => (
    <div className="auth-screen">
      <div className="auth-decoration auth-decoration-one"></div>
      <div className="auth-decoration auth-decoration-two"></div>

      <div className="auth-card">
        <div className="auth-brand">
          <div className="brand-icon">S</div>

          <div>
            <h2>
              ScamShield<span>AI</span>
            </h2>

            <small>THREAT INTELLIGENCE</small>
          </div>
        </div>

        <div className="auth-heading">
          <span className="eyebrow">
            YOUR DIGITAL SAFETY SPACE
          </span>

          <h1>
            {authMode === "login"
              ? "Welcome back."
              : "Create account."}
          </h1>

          <p>
            {authMode === "login"
              ? "Sign in to access your security dashboard."
              : "Join ScamShield AI and keep your digital world safer."}
          </p>
        </div>

        <div className="auth-switch">
          <button
            type="button"
            className={
              authMode === "login"
                ? "auth-switch-active"
                : ""
            }
            onClick={() => {
              setAuthMode("login");
              setAuthError("");
              setAuthSuccess("");
            }}
          >
            Login
          </button>

          <button
            type="button"
            className={
              authMode === "signup"
                ? "auth-switch-active"
                : ""
            }
            onClick={() => {
              setAuthMode("signup");
              setAuthError("");
              setAuthSuccess("");
            }}
          >
            Sign Up
          </button>
        </div>

        <form
          className="auth-form"
          onSubmit={handleAuthSubmit}
        >
          {authMode === "signup" && (
            <label>
              Full Name

              <input
                type="text"
                placeholder="Enter your full name"
                value={fullName}
                onChange={(e) =>
                  setFullName(e.target.value)
                }
                autoComplete="name"
                required
              />
            </label>
          )}

          <label>
            Email Address

            <input
              type="email"
              placeholder="you@example.com"
              value={authEmail}
              onChange={(e) =>
                setAuthEmail(e.target.value)
              }
              autoComplete="email"
              required
            />
          </label>

          <label>
            Password

            <div className="password-wrap">
              <input
                type={showPassword ? "text" : "password"}
                placeholder={
                  authMode === "signup"
                    ? "Minimum 8 characters"
                    : "Enter your password"
                }
                value={authPassword}
                onChange={(e) =>
                  setAuthPassword(e.target.value)
                }
                autoComplete={
                  authMode === "login"
                    ? "current-password"
                    : "new-password"
                }
                required
              />

              <button
                type="button"
                onClick={() =>
                  setShowPassword(!showPassword)
                }
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
          </label>

          {authMode === "signup" && (
            <label>
              Confirm Password

              <input
                type="password"
                placeholder="Re-enter your password"
                value={confirmPassword}
                onChange={(e) =>
                  setConfirmPassword(e.target.value)
                }
                autoComplete="new-password"
                required
              />
            </label>
          )}

          {authError && (
            <div className="auth-alert auth-error">
              {authError}
            </div>
          )}

          {authSuccess && (
            <div className="auth-alert auth-success">
              {authSuccess}
            </div>
          )}

          <button
            className="auth-submit"
            type="submit"
            disabled={authLoading}
          >
            {authLoading
              ? "Please wait..."
              : authMode === "login"
              ? "Sign In"
              : "Create Account"}

            {!authLoading && <span>→</span>}
          </button>
        </form>

        <div className="auth-security-note">
          <span>⬡</span>
          Your account and scan history are protected.
        </div>
      </div>

      <p className="auth-footer">
        © 2026 ScamShield AI · Built for a safer digital world.
      </p>
    </div>
  );

  // Show loading screen while verifying saved login.
  if (!authReady) {
    return (
      <div className="auth-loading-screen">
        <div className="loading-mark">S</div>
        <p>Preparing your secure workspace...</p>
      </div>
    );
  }

  // Show login/signup screen when user is not authenticated.
  if (!token || !user) {
    return renderAuth();
  }

  const pageTitles = {
    dashboard: "Dashboard",
    scanner: scanners[activeScanner].title,
    history: "Scan History",
    analytics: "Analytics",
  };

  // Main application layout.
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>

          <div>
            <h2>
              ScamShield<span>AI</span>
            </h2>

            <small>THREAT INTELLIGENCE</small>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav>
          <button
            className={`nav-item ${
              page === "dashboard" ? "active" : ""
            }`}
            onClick={() => navigateTo("dashboard")}
            type="button"
          >
            ▦ <span>Dashboard</span>
          </button>

          <button
            className={`nav-item ${
              page === "scanner" && activeScanner === "url"
                ? "selected"
                : ""
            }`}
            onClick={() => handleScannerChange("url")}
            type="button"
          >
            ⌕ <span>URL Scanner</span>
          </button>

          <button
            className={`nav-item ${
              page === "scanner" && activeScanner === "email"
                ? "selected"
                : ""
            }`}
            onClick={() => handleScannerChange("email")}
            type="button"
          >
            ✉ <span>Email Scanner</span>
          </button>

          <button
            className={`nav-item ${
              page === "scanner" && activeScanner === "message"
                ? "selected"
                : ""
            }`}
            onClick={() => handleScannerChange("message")}
            type="button"
          >
            ✉ <span>SMS Scanner</span>
          </button>

          <button
            className={`nav-item ${
              page === "scanner" && activeScanner === "call"
                ? "selected"
                : ""
            }`}
            onClick={() => handleScannerChange("call")}
            type="button"
          >
            ☎ <span>Call Scanner</span>
          </button>

          <button
            className={`nav-item ${
              page === "history" ? "active" : ""
            }`}
            onClick={() => navigateTo("history")}
            type="button"
          >
            ◷ <span>Scan History</span>
          </button>

          <button
            className={`nav-item ${
              page === "analytics" ? "active" : ""
            }`}
            onClick={() => navigateTo("analytics")}
            type="button"
          >
            ▥ <span>Analytics</span>
          </button>
        </nav>

        <div className="sidebar-bottom">
          <div className="protection-card">
            <div className="shield-symbol">⬡</div>

            <strong>Stay Protected</strong>

            <p>
              Stay alert. Verify every suspicious link and message before interacting.
            </p>
          </div>

          <div className="profile">
            <div className="avatar">{userInitial}</div>

            <div className="profile-details">
              <strong>{displayName}</strong>
              <small>Personal Workspace</small>
            </div>
          </div>

          <button
            className="logout-button"
            onClick={handleLogout}
            type="button"
          >
            ↪ <span>Log Out</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace /</span>
            <strong> {pageTitles[page]}</strong>
          </div>

          <div className="topbar-right">
            <span
              className={`status-dot ${backendStatus}`}
            ></span>

            <span className="connection-text">
              Backend{" "}
              {backendStatus === "online"
                ? "Connected"
                : backendStatus === "connecting"
                ? "Connecting..."
                : "Offline"}
            </span>

            <div className="top-avatar">{userInitial}</div>
          </div>
        </header>

        {page === "dashboard" && renderDashboard()}
        {page === "scanner" && renderScanner()}
        {page === "history" && renderHistory()}
        {page === "analytics" && renderAnalytics()}

        <footer>
          <span>© 2026 ScamShield AI</span>
          <span>Built for a safer digital world.</span>
        </footer>
      </main>
    </div>
  );
}

export default App;

