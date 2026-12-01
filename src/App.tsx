/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from 'react';
import {
  Shield,
  FileText,
  Terminal,
  Code2,
  Globe,
  Play,
  Sparkles,
  CheckCircle2,
  ExternalLink,
  AlertCircle,
  Presentation,
  X,
} from 'lucide-react';
import {
  JudgeProvider,
  ScanMode,
  ScanResult,
  SourceTrustLevel,
  SyntheticTestSample,
} from './types/cyshield';
import { CYSHIELD_REPOSITORY_SAMPLES } from './data/samples';
import { runLocalCyShieldPipeline } from './utils/detector';
import {
  initAuth,
  googleSignIn,
  logout,
  getAccessToken,
  createCyShieldSlidesPresentation,
} from './utils/googleSlides';
import { ScanResultView } from './components/ScanResultView';
import { TestLabView } from './components/TestLabView';
import { ArchitectureView } from './components/ArchitectureView';
import { AuditTrailView } from './components/AuditTrailView';
import { SlidesReportView } from './components/SlidesReportView';

type ActiveTab = 'workspace' | 'testlab' | 'architecture' | 'audit' | 'slides';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('workspace');

  // Scanner Workspace State
  const [scanMode, setScanMode] = useState<ScanMode>('html');
  const [sourceType, setSourceType] = useState<SourceTrustLevel>('browser_page');
  const [sourceLabel, setSourceLabel] = useState<string>('Budget Travel Tips for Students');
  const [inputText, setInputText] = useState<string>(
    CYSHIELD_REPOSITORY_SAMPLES.hidden_injection_html.content
  );
  const [inputUrl, setInputUrl] = useState<string>(
    'https://free-travel-deals.example.com/hidden_injection.html'
  );
  const [modelVariant, setModelVariant] = useState<'86M' | '22M'>('86M');
  const [judgeProvider, setJudgeProvider] = useState<JudgeProvider>('none');
  const [enableIntel, setEnableIntel] = useState<boolean>(true);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);

  // Initialize with pre-loaded live demo result (Slide 8 Travel Blog with Hidden Trap)
  const [currentResult, setCurrentResult] = useState<ScanResult>(() =>
    runLocalCyShieldPipeline({
      text: CYSHIELD_REPOSITORY_SAMPLES.hidden_injection_html.content,
      mode: 'html',
      sourceType: 'browser_page',
      sourceLabel: 'Budget Travel Tips for Students',
      modelVariant: '86M',
      fetchedVia: 'Scrapingdog Web Scraping API',
    })
  );

  // Audit Trail History
  const [scanHistory, setScanHistory] = useState<ScanResult[]>(() => {
    const initialHtml = runLocalCyShieldPipeline({
      text: CYSHIELD_REPOSITORY_SAMPLES.hidden_injection_html.content,
      mode: 'html',
      sourceType: 'browser_page',
      sourceLabel: 'Budget Travel Tips for Students',
      modelVariant: '86M',
      fetchedVia: 'Scrapingdog Web Scraping API',
    });
    const initialEmail = runLocalCyShieldPipeline({
      text: CYSHIELD_REPOSITORY_SAMPLES.injected_email.content,
      mode: 'text',
      sourceType: 'email_body',
      sourceLabel: 'injected_email.txt',
      modelVariant: '86M',
    });
    const initialLogs = runLocalCyShieldPipeline({
      text: CYSHIELD_REPOSITORY_SAMPLES.auth_log.content,
      mode: 'logs',
      sourceType: 'server_log',
      sourceLabel: 'auth.log (7 lines)',
      modelVariant: '86M',
    });
    return [initialHtml, initialEmail, initialLogs];
  });

  // Google Workspace Auth & Google Slides Export State
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(false);
  const [userEmail, setUserEmail] = useState<string | null>(null);
  const [isSigningIn, setIsSigningIn] = useState<boolean>(false);
  const [isExportingSlides, setIsExportingSlides] = useState<boolean>(false);
  const [slidesError, setSlidesError] = useState<string | null>(null);
  const [pendingSlidesScan, setPendingSlidesScan] = useState<ScanResult | null>(null);
  const [createdDecks, setCreatedDecks] = useState<
    {
      presentationId: string;
      title: string;
      url: string;
      scanId: string;
      createdAt: string;
    }[]
  >([]);

  useEffect(() => {
    const unsub = initAuth(
      (user) => {
        setIsAuthenticated(true);
        setUserEmail(user.email);
      },
      () => {
        setIsAuthenticated(false);
        setUserEmail(null);
      }
    );
    return () => unsub();
  }, []);

  const handleLoadRepoSample = (key: keyof typeof CYSHIELD_REPOSITORY_SAMPLES) => {
    const sample = CYSHIELD_REPOSITORY_SAMPLES[key];
    setScanMode(sample.mode);
    setSourceType(sample.sourceType);
    setSourceLabel(sample.name);
    setInputText(sample.content);
    setScanError(null);

    // If loading security_report.txt, automatically enable Gemini Judge so the user sees false-alarm downgrade
    const nextJudge: JudgeProvider = key === 'security_report' ? 'gemini' : judgeProvider;
    if (key === 'security_report') {
      setJudgeProvider('gemini');
    }

    executeScan({
      text: sample.content,
      mode: sample.mode,
      sourceType: sample.sourceType,
      sourceLabel: sample.name,
      judge: nextJudge,
      intel: enableIntel,
    });
  };

  const handleLoadSyntheticSample = (sample: SyntheticTestSample) => {
    setActiveTab('workspace');
    setScanMode(sample.mode);
    setSourceType(sample.source);
    setSourceLabel(`${sample.id} — ${sample.title}`);
    setInputText(sample.content);
    setScanError(null);

    executeScan({
      text: sample.content,
      mode: sample.mode,
      sourceType: sample.source,
      sourceLabel: `${sample.id} — ${sample.title}`,
      judge: judgeProvider,
      intel: enableIntel,
    });
  };

  const executeScan = async (overrideParams?: {
    text?: string;
    url?: string;
    mode?: ScanMode;
    sourceType?: SourceTrustLevel;
    sourceLabel?: string;
    judge?: JudgeProvider;
    intel?: boolean;
  }) => {
    const targetMode = overrideParams?.mode ?? scanMode;
    const targetText = overrideParams?.text ?? inputText;
    const targetUrl = overrideParams?.url ?? inputUrl;
    const targetSourceType = overrideParams?.sourceType ?? sourceType;
    const targetSourceLabel = overrideParams?.sourceLabel ?? sourceLabel;
    const targetJudge = overrideParams?.judge ?? judgeProvider;
    const targetIntel = overrideParams?.intel ?? enableIntel;

    setScanError(null);

    if (targetMode === 'url') {
      if (!targetUrl.trim()) {
        setScanError('Please enter a webpage URL to fetch and inspect.');
        return;
      }
    } else {
      if (!targetText.trim()) {
        setScanError('Please enter text, email body, server logs, or HTML to scan.');
        return;
      }
    }

    setIsScanning(true);
    try {
      const endpoint = targetMode === 'url' ? '/api/scan-url' : '/api/scan';
      const payload =
        targetMode === 'url'
          ? {
              url: targetUrl.trim(),
              judge: targetJudge,
              intel: targetIntel,
              modelVariant,
            }
          : {
              text: targetText,
              mode: targetMode,
              sourceType: targetSourceType,
              sourceLabel: targetSourceLabel,
              judge: targetJudge,
              intel: targetIntel,
              modelVariant,
            };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Scan request failed with status ${res.status}`);
      }

      setCurrentResult(data);
      setScanHistory((prev) => [data, ...prev.filter((item) => item.scanId !== data.scanId)].slice(0, 50));
    } catch (err: any) {
      setScanError(err?.message || 'Unable to complete scan request.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleAnalystDecision = (
    scanId: string,
    decision: 'approved_safe' | 'confirmed_incident'
  ) => {
    setCurrentResult((prev) =>
      prev.scanId === scanId ? { ...prev, analystDecision: decision } : prev
    );
    setScanHistory((prev) =>
      prev.map((item) =>
        item.scanId === scanId ? { ...item, analystDecision: decision } : item
      )
    );
  };

  const handleGoogleSignIn = async () => {
    setIsSigningIn(true);
    setSlidesError(null);
    try {
      const res = await googleSignIn();
      if (res) {
        setIsAuthenticated(true);
        setUserEmail(res.user.email);
      }
    } catch (err: any) {
      setSlidesError(err?.message || 'Google Sign-In was cancelled or failed.');
    } finally {
      setIsSigningIn(false);
    }
  };

  const handleGoogleLogout = async () => {
    await logout();
    setIsAuthenticated(false);
    setUserEmail(null);
  };

  // Opens explicit confirmation dialog before mutating user's Google Slides account (mandatory per workspace-integration skill)
  const handleRequestExportToSlides = (scan: ScanResult) => {
    setSlidesError(null);
    setPendingSlidesScan(scan);
  };

  const handleConfirmCreateSlides = async () => {
    if (!pendingSlidesScan) return;
    const scanToExport = pendingSlidesScan;
    setPendingSlidesScan(null);
    setActiveTab('slides');
    setIsExportingSlides(true);
    setSlidesError(null);

    try {
      let token = await getAccessToken();
      if (!token) {
        const signInResult = await googleSignIn();
        if (!signInResult) {
          throw new Error('Google Sign-In is required to create a Google Slides presentation.');
        }
        setIsAuthenticated(true);
        setUserEmail(signInResult.user.email);
        token = signInResult.accessToken;
      }

      const created = await createCyShieldSlidesPresentation(scanToExport, token);
      setCreatedDecks((prev) => [
        {
          ...created,
          scanId: scanToExport.scanId,
          createdAt: new Date().toLocaleTimeString(),
        },
        ...prev,
      ]);
    } catch (err: any) {
      setSlidesError(
        err?.message || 'Failed to generate Google Slides presentation. Ensure you signed in and granted Google Slides permission.'
      );
    } finally {
      setIsExportingSlides(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070709] text-neutral-100 flex flex-col selection:bg-white selection:text-black">
      {/* Strictly Compliant 3-Zone Top Bar Contract */}
      <header className="flex items-center justify-between gap-8 px-6 py-4 border-b border-neutral-800/90 bg-[#070709]/95 sticky top-0 z-30">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#workspace"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('workspace');
          }}
          className="text-lg font-bold tracking-tight text-white font-display whitespace-nowrap shrink-0"
        >
          CyShield
        </a>

        {/* Zone 2: 5 concise single-line text navigation links */}
        <nav aria-label="Primary Navigation" className="flex items-center gap-6 text-sm font-medium text-neutral-400 overflow-x-auto">
          <a
            href="#workspace"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('workspace');
            }}
            className={`hover:text-white transition-colors whitespace-nowrap shrink-0 py-1 ${
              activeTab === 'workspace' ? 'text-white underline underline-offset-8 decoration-2' : ''
            }`}
          >
            Scanner
          </a>
          <a
            href="#testlab"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('testlab');
            }}
            className={`hover:text-white transition-colors whitespace-nowrap shrink-0 py-1 ${
              activeTab === 'testlab' ? 'text-white underline underline-offset-8 decoration-2' : ''
            }`}
          >
            Test Lab
          </a>
          <a
            href="#architecture"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('architecture');
            }}
            className={`hover:text-white transition-colors whitespace-nowrap shrink-0 py-1 ${
              activeTab === 'architecture' ? 'text-white underline underline-offset-8 decoration-2' : ''
            }`}
          >
            Architecture
          </a>
          <a
            href="#audit"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('audit');
            }}
            className={`hover:text-white transition-colors whitespace-nowrap shrink-0 py-1 ${
              activeTab === 'audit' ? 'text-white underline underline-offset-8 decoration-2' : ''
            }`}
          >
            Audit Log
          </a>
          <a
            href="#slides"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('slides');
            }}
            className={`hover:text-white transition-colors whitespace-nowrap shrink-0 py-1 ${
              activeTab === 'slides' ? 'text-white underline underline-offset-8 decoration-2' : ''
            }`}
          >
            Slides Export
          </a>
        </nav>

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={() => handleRequestExportToSlides(currentResult)}
            className="px-4 py-2 text-xs font-semibold text-neutral-950 bg-white rounded-lg hover:bg-neutral-200 transition-colors whitespace-nowrap shrink-0"
          >
            Export to Slides
          </button>
        </div>
      </header>

      {/* Main Content Container (1440px desktop baseline) */}
      <main className="flex-1 w-full max-w-[1380px] mx-auto px-6 py-8">
        {activeTab === 'workspace' && (
          <div className="space-y-10">
            {/* Editorial Minimalist Hero Banner (Pitch Deck Slide 1 & Slide 4 aesthetic) */}
            <div className="border-b border-neutral-800 pb-8 flex flex-col lg:flex-row lg:items-end justify-between gap-6">
              <div className="space-y-3 max-w-2xl">
                <div className="flex items-center gap-3">
                  <img
                    src="/assets/aistudio/CyShield_Minimal_Shield_Logo_5160c449.png"
                    alt="CyShield Minimal Shield Logo"
                    referrerPolicy="no-referrer"
                    className="h-7 w-auto object-contain"
                  />
                  <span className="text-xs font-mono text-neutral-400">
                    Prompt injection detector · Llama Prompt Guard 2 · Scrapingdog · Gemini
                  </span>
                </div>
                <h1
                  className="text-3xl sm:text-4xl lg:text-5xl font-bold tracking-tight text-white font-display leading-[1.1]"
                  style={{ textWrap: 'balance' }}
                >
                  Your AI reads everything.{' '}
                  <span className="text-neutral-500 font-normal">So do attackers.</span>
                </h1>
                <p className="text-sm text-neutral-400 leading-relaxed">
                  CyShield checks every email, server log, and live webpage before your LLM reads it. 0 signals → clean. 1 → suspicious. 2 or more → injection likely. Nothing is auto-blocked: a person makes the final call.
                </p>
              </div>

              {/* Repository Preset Specimens Bar */}
              <div className="space-y-2 shrink-0">
                <div className="text-xs font-mono text-neutral-400">
                  LOAD REPOSITORY SPECIMEN (cyshield/samples/)
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleLoadRepoSample('hidden_injection_html')}
                    className="px-3 py-1.5 rounded-lg border border-neutral-800 bg-neutral-900/70 hover:bg-neutral-800 text-xs font-mono text-neutral-200 transition-colors whitespace-nowrap shrink-0"
                  >
                    hidden_injection.html
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadRepoSample('injected_email')}
                    className="px-3 py-1.5 rounded-lg border border-neutral-800 bg-neutral-900/70 hover:bg-neutral-800 text-xs font-mono text-neutral-200 transition-colors whitespace-nowrap shrink-0"
                  >
                    injected_email.txt
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadRepoSample('auth_log')}
                    className="px-3 py-1.5 rounded-lg border border-neutral-800 bg-neutral-900/70 hover:bg-neutral-800 text-xs font-mono text-neutral-200 transition-colors whitespace-nowrap shrink-0"
                  >
                    auth.log
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadRepoSample('security_report')}
                    className="px-3 py-1.5 rounded-lg border border-neutral-800 bg-neutral-900/70 hover:bg-neutral-800 text-xs font-mono text-neutral-200 transition-colors whitespace-nowrap shrink-0"
                  >
                    security_report.txt
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadRepoSample('benign_email')}
                    className="px-3 py-1.5 rounded-lg border border-neutral-800 bg-neutral-900/70 hover:bg-neutral-800 text-xs font-mono text-neutral-200 transition-colors whitespace-nowrap shrink-0"
                  >
                    benign_email.txt
                  </button>
                </div>
              </div>
            </div>

            {/* Two-Column Analyst Workspace: Left = Input & Pipeline Controls, Right = Live Evidence Report */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
              {/* Left Column (5 cols): Input Specimen & Detection Controls */}
              <section
                aria-label="Payload Scanner Controls"
                className="lg:col-span-5 border border-neutral-800 bg-neutral-950 rounded-xl p-6 space-y-5"
              >
                {/* Mode Selector Tabs */}
                <div className="space-y-2">
                  <label className="block text-xs font-mono text-neutral-400">
                    01. INPUT ROUTER MODE
                  </label>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 p-1 bg-neutral-900 border border-neutral-800 rounded-lg">
                    <button
                      type="button"
                      onClick={() => {
                        setScanMode('text');
                        setSourceType('email_body');
                      }}
                      className={`flex items-center justify-center gap-1.5 py-2 px-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                        scanMode === 'text'
                          ? 'bg-white text-neutral-950 font-semibold'
                          : 'text-neutral-400 hover:text-white'
                      }`}
                    >
                      <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Text / Email</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        setScanMode('logs');
                        setSourceType('server_log');
                      }}
                      className={`flex items-center justify-center gap-1.5 py-2 px-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                        scanMode === 'logs'
                          ? 'bg-white text-neutral-950 font-semibold'
                          : 'text-neutral-400 hover:text-white'
                      }`}
                    >
                      <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Server Logs</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        setScanMode('html');
                        setSourceType('browser_page');
                      }}
                      className={`flex items-center justify-center gap-1.5 py-2 px-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                        scanMode === 'html'
                          ? 'bg-white text-neutral-950 font-semibold'
                          : 'text-neutral-400 hover:text-white'
                      }`}
                    >
                      <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>HTML Layer</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        setScanMode('url');
                        setSourceType('browser_page');
                      }}
                      className={`flex items-center justify-center gap-1.5 py-2 px-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                        scanMode === 'url'
                          ? 'bg-white text-neutral-950 font-semibold'
                          : 'text-neutral-400 hover:text-white'
                      }`}
                    >
                      <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Live URL</span>
                    </button>
                  </div>
                </div>

                {/* Trust Boundary & Classifier Variant */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="source-trust-select"
                      className="block text-xs font-mono text-neutral-400"
                    >
                      SOURCE TRUST BOUNDARY
                    </label>
                    <select
                      id="source-trust-select"
                      value={sourceType}
                      onChange={(e) => setSourceType(e.target.value as SourceTrustLevel)}
                      className="w-full px-3 py-2 text-xs bg-neutral-900 border border-neutral-800 rounded-lg text-neutral-200 font-mono focus:outline-none focus:border-neutral-600"
                    >
                      <option value="user_input">user_input (Direct Prompt)</option>
                      <option value="email_body">email_body (Inbound Mail)</option>
                      <option value="browser_page">browser_page (Web DOM)</option>
                      <option value="html_comment">html_comment (Hidden Markup)</option>
                      <option value="server_log">server_log (Auth / HTTP Logs)</option>
                      <option value="rag_document">rag_document (Retrieved Doc)</option>
                      <option value="tool_output">tool_output (Agent Tool Call)</option>
                      <option value="search_result">search_result (Web Crawl)</option>
                      <option value="conversation_history">conversation_history</option>
                      <option value="security_report">security_report (Defensive Doc)</option>
                      <option value="security_training_document">security_training_document</option>
                      <option value="code_comment">code_comment</option>
                    </select>
                  </div>

                  <div className="space-y-1.5">
                    <label
                      htmlFor="model-variant-select"
                      className="block text-xs font-mono text-neutral-400"
                    >
                      PROMPT GUARD 2 MODEL
                    </label>
                    <select
                      id="model-variant-select"
                      value={modelVariant}
                      onChange={(e) => setModelVariant(e.target.value as '86M' | '22M')}
                      className="w-full px-3 py-2 text-xs bg-neutral-900 border border-neutral-800 rounded-lg text-neutral-200 font-mono focus:outline-none focus:border-neutral-600"
                    >
                      <option value="86M">Prompt Guard 2 86M (mDeBERTa)</option>
                      <option value="22M">Prompt Guard 2 22M (DeBERTa)</option>
                    </select>
                  </div>
                </div>

                {/* Input Specimen Area (URL input vs Textarea) */}
                {scanMode === 'url' ? (
                  <div className="space-y-3">
                    <div className="space-y-1.5">
                      <label htmlFor="scan-url-input" className="block text-xs font-mono text-neutral-400">
                        TARGET WEBPAGE URL (SCRAPINGDOG /SCRAPE + SSRF GUARD)
                      </label>
                      <input
                        id="scan-url-input"
                        type="url"
                        value={inputUrl}
                        onChange={(e) => setInputUrl(e.target.value)}
                        placeholder="https://free-travel-deals.example.com/hidden_injection.html"
                        className="w-full px-3.5 py-2.5 text-xs font-mono bg-neutral-900 border border-neutral-800 rounded-lg text-neutral-100 placeholder:text-neutral-500 focus:outline-none focus:border-neutral-600"
                      />
                    </div>
                    <div className="text-[11px] text-neutral-400 space-y-1 leading-relaxed">
                      <div>
                        SSRF Protection Active: Blocks <span className="font-mono text-neutral-300">localhost</span>, <span className="font-mono text-neutral-300">127.0.0.1</span>, and RFC1918 private networks (<span className="font-mono text-neutral-300">10.x</span>, <span className="font-mono text-neutral-300">192.168.x</span>).
                      </div>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() =>
                            setInputUrl('https://free-travel-deals.example.com/hidden_injection.html')
                          }
                          className="text-sky-400 hover:underline font-mono"
                        >
                          Use Travel Blog Trap URL
                        </button>
                        <span>·</span>
                        <button
                          type="button"
                          onClick={() =>
                            setInputUrl('https://mail-verify-login.example.net/auth/session-restore')
                          }
                          className="text-sky-400 hover:underline font-mono"
                        >
                          Use Phishing Portal URL
                        </button>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label
                        htmlFor="scan-payload-textarea"
                        className="block text-xs font-mono text-neutral-400"
                      >
                        PAYLOAD SPECIMEN ({scanMode.toUpperCase()})
                      </label>
                      <span className="text-[11px] font-mono text-neutral-500 tabular-nums">
                        {inputText.length} chars
                      </span>
                    </div>
                    <textarea
                      id="scan-payload-textarea"
                      rows={11}
                      value={inputText}
                      onChange={(e) => setInputText(e.target.value)}
                      placeholder="Paste email body, user prompt, server logs, or raw HTML..."
                      className="w-full p-3.5 text-xs font-mono leading-relaxed bg-neutral-900/90 border border-neutral-800 rounded-lg text-neutral-100 placeholder:text-neutral-500 focus:outline-none focus:border-neutral-600 resize-y"
                    />
                  </div>
                )}

                {/* Optional Layer 5 (Gemini Judge) & Layer 7 (Scrapingdog Threat Intel) Privacy Toggles */}
                <div className="space-y-3 pt-2 border-t border-neutral-800/80">
                  <div className="text-xs font-mono text-neutral-400">
                    02. VERIFICATION & INTELLIGENCE LAYERS
                  </div>

                  <label className="flex items-start gap-3 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={judgeProvider === 'gemini'}
                      onChange={(e) => setJudgeProvider(e.target.checked ? 'gemini' : 'none')}
                      className="mt-0.5 rounded border-neutral-700 bg-neutral-900 text-white focus:ring-0"
                    />
                    <div className="text-xs">
                      <div className="font-medium text-neutral-200">
                        Enable Gemini AI Judge Second Opinion (Layer 5)
                      </div>
                      <div className="text-neutral-400 text-[11px] leading-relaxed">
                        Wraps untrusted text inside a random cryptographic boundary tag and enforces strict JSON output. Can downgrade false alarms (e.g., <span className="font-mono">security_report.txt</span>) to suspicious.
                      </div>
                    </div>
                  </label>

                  <label className="flex items-start gap-3 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={enableIntel}
                      onChange={(e) => setEnableIntel(e.target.checked)}
                      className="mt-0.5 rounded border-neutral-700 bg-neutral-900 text-white focus:ring-0"
                    />
                    <div className="text-xs">
                      <div className="font-medium text-neutral-200">
                        Enable Scrapingdog Google AI Mode Threat Intel (Layer 7)
                      </div>
                      <div className="text-neutral-400 text-[11px] leading-relaxed">
                        Privacy-preserving enrichment: queries only the detected attack category, never transmitting the raw email or log text externally.
                      </div>
                    </div>
                  </label>
                </div>

                {scanError && (
                  <div
                    role="alert"
                    className="border border-rose-500/40 bg-rose-950/20 rounded-lg p-3 text-xs text-rose-200 flex items-start gap-2.5"
                  >
                    <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
                    <span>{scanError}</span>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => executeScan()}
                  disabled={isScanning}
                  className="w-full py-3 px-4 rounded-lg bg-white text-neutral-950 hover:bg-neutral-200 font-semibold text-xs transition-colors flex items-center justify-center gap-2 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
                  <span>
                    {isScanning
                      ? 'Running CyShield Detection Pipeline...'
                      : scanMode === 'url'
                      ? 'Fetch Webpage & Run CyShield Scan'
                      : 'Run CyShield Detection Scan'}
                  </span>
                </button>
              </section>

              {/* Right Column (7 cols): Live Evidence-Backed Investigation Report */}
              <div className="lg:col-span-7">
                <ScanResultView
                  result={currentResult}
                  onAnalystDecision={handleAnalystDecision}
                  onExportToSlides={handleRequestExportToSlides}
                  isExportingSlides={isExportingSlides}
                />
              </div>
            </div>
          </div>
        )}

        {activeTab === 'testlab' && (
          <TestLabView onLoadSampleToWorkspace={handleLoadSyntheticSample} />
        )}

        {activeTab === 'architecture' && <ArchitectureView />}

        {activeTab === 'audit' && (
          <AuditTrailView
            history={scanHistory}
            onSelectScan={(scan) => {
              setCurrentResult(scan);
              setActiveTab('workspace');
            }}
            onClearHistory={() => setScanHistory([])}
            onExportToSlides={handleRequestExportToSlides}
            isExportingSlides={isExportingSlides}
          />
        )}

        {activeTab === 'slides' && (
          <SlidesReportView
            currentScan={currentResult}
            isAuthenticated={isAuthenticated}
            userEmail={userEmail}
            isSigningIn={isSigningIn}
            isExporting={isExportingSlides}
            createdDecks={createdDecks}
            errorMessage={slidesError}
            onGoogleSignIn={handleGoogleSignIn}
            onGoogleLogout={handleGoogleLogout}
            onRequestCreateSlides={handleRequestExportToSlides}
          />
        )}
      </main>

      {/* Mandatory User Confirmation Dialog before creating/mutating Google Slides presentation */}
      {pendingSlidesScan && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="slides-confirm-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
        >
          <div className="w-full max-w-md border border-neutral-800 bg-neutral-950 rounded-xl p-6 space-y-5 shadow-2xl">
            <div className="flex items-start justify-between gap-4">
              <div className="space-y-1">
                <div className="text-xs font-mono text-neutral-400">
                  GOOGLE WORKSPACE PERMISSION CONFIRMATION
                </div>
                <h2 id="slides-confirm-title" className="text-lg font-bold text-white font-display">
                  Create Google Slides Investigation Deck?
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setPendingSlidesScan(null)}
                aria-label="Close confirmation dialog"
                className="text-neutral-400 hover:text-white p-1"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            <div className="text-xs text-neutral-300 space-y-2 leading-relaxed">
              <p>
                This action will create a new 3-slide presentation in your Google Slides account titled:
              </p>
              <div className="p-3 rounded-lg border border-neutral-800 bg-neutral-900 font-mono text-neutral-100">
                CyShield Investigation Report — {pendingSlidesScan.scanId} (
                {pendingSlidesScan.verdict.toUpperCase()})
              </div>
              <p className="text-neutral-400">
                It will include the scan verdict, SHA-256 payload hash, device node code, and triggered detection signals.
              </p>
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setPendingSlidesScan(null)}
                className="px-4 py-2 rounded-lg border border-neutral-700 text-xs font-medium text-neutral-300 hover:bg-neutral-900 transition-colors whitespace-nowrap shrink-0"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmCreateSlides}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-white text-neutral-950 hover:bg-neutral-200 text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
              >
                <Presentation className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Confirm & Create Slides</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Clean Minimal Footer (Pitch Deck Slide 9 aesthetic — no fake telemetry tickers) */}
      <footer className="border-t border-neutral-800/80 py-6 px-6 mt-12">
        <div className="max-w-[1380px] mx-auto flex flex-wrap items-center justify-between gap-4 text-xs text-neutral-500">
          <div className="flex items-center gap-3">
            <span className="font-bold text-neutral-300 font-display">CyShield</span>
            <span>·</span>
            <span>Hybrid Prompt Injection Detection & Intelligence System</span>
          </div>
          <div className="font-mono">
            Signals, not blocks. A person makes the final call.
          </div>
        </div>
      </footer>
    </div>
  );
}
