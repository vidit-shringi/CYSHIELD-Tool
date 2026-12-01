import React from 'react';
import { Presentation, ExternalLink, LogOut, CheckCircle2, AlertCircle } from 'lucide-react';
import { ScanResult } from '../types/cyshield';

interface SlidesDeckRecord {
  presentationId: string;
  title: string;
  url: string;
  scanId: string;
  createdAt: string;
}

interface SlidesReportViewProps {
  currentScan: ScanResult;
  isAuthenticated: boolean;
  userEmail: string | null;
  isSigningIn: boolean;
  isExporting: boolean;
  createdDecks: SlidesDeckRecord[];
  errorMessage: string | null;
  onGoogleSignIn: () => void;
  onGoogleLogout: () => void;
  onRequestCreateSlides: (scan: ScanResult) => void;
}

export const SlidesReportView: React.FC<SlidesReportViewProps> = ({
  currentScan,
  isAuthenticated,
  userEmail,
  isSigningIn,
  isExporting,
  createdDecks,
  errorMessage,
  onGoogleSignIn,
  onGoogleLogout,
  onRequestCreateSlides,
}) => {
  return (
    <div className="space-y-10">
      {/* Header */}
      <div className="border-b border-neutral-800 pb-6 flex flex-wrap items-end justify-between gap-6">
        <div className="space-y-2 max-w-2xl">
          <div className="text-xs font-mono text-neutral-400 tracking-wide">
            05 — EXECUTIVE REPORTING & GOOGLE SLIDES EXPORT
          </div>
          <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-white font-display">
            Evidence-backed briefings in one click.
          </h1>
          <p className="text-sm text-neutral-400 leading-relaxed">
            Connect your Google Workspace account to generate structured 3-slide executive security briefings in Google Slides containing the scan verdict, SHA-256 payload digest, hidden HTML segment breakdown, and Gemini Judge analysis.
          </p>
        </div>

        {/* Google Auth Status or Official Sign-In Button */}
        <div>
          {isAuthenticated ? (
            <div className="flex items-center gap-3">
              <span className="text-xs text-neutral-300 font-mono">
                Connected: <strong className="text-white">{userEmail || 'Google Workspace'}</strong>
              </span>
              <button
                type="button"
                onClick={onGoogleLogout}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-neutral-700 text-xs font-medium text-neutral-300 hover:bg-neutral-900 transition-colors whitespace-nowrap shrink-0"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={onGoogleSignIn}
              disabled={isSigningIn}
              className="inline-flex items-center gap-3 px-4 py-2.5 rounded-lg bg-white text-neutral-900 hover:bg-neutral-100 font-medium text-xs transition-colors shadow-sm disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <svg
                version="1.1"
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 48 48"
                className="w-4 h-4 shrink-0"
                aria-hidden="true"
              >
                <path
                  fill="#EA4335"
                  d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                />
                <path
                  fill="#4285F4"
                  d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                />
                <path
                  fill="#FBBC05"
                  d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                />
                <path
                  fill="#34A853"
                  d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                />
              </svg>
              <span>{isSigningIn ? 'Connecting Google...' : 'Sign in with Google'}</span>
            </button>
          )}
        </div>
      </div>

      {errorMessage && (
        <div className="border border-rose-500/40 bg-rose-950/20 rounded-xl p-4 flex items-start gap-3 text-xs text-rose-200">
          <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div>{errorMessage}</div>
        </div>
      )}

      {/* Active Scan Deck Blueprint Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        <div className="lg:col-span-7 border border-neutral-800 bg-neutral-950 rounded-xl p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-neutral-800 pb-4">
            <div>
              <div className="text-xs font-mono text-neutral-400">READY FOR PRESENTATION EXPORT</div>
              <h2 className="text-lg font-bold text-white font-display">
                {currentScan.sourceLabel} ({currentScan.scanId})
              </h2>
            </div>

            <button
              type="button"
              onClick={() => onRequestCreateSlides(currentScan)}
              disabled={isExporting}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-semibold bg-white text-neutral-950 hover:bg-neutral-200 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Presentation className="w-4 h-4" aria-hidden="true" />
              <span>{isExporting ? 'Creating Google Slides...' : 'Generate Google Slides Deck'}</span>
            </button>
          </div>

          <div className="space-y-4 text-xs">
            <div className="text-neutral-400 font-mono">
              3-SLIDE PRESENTATION STRUCTURE TO BE CREATED:
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-4 space-y-2">
                <div className="font-mono text-neutral-500">SLIDE 01</div>
                <div className="font-semibold text-white">Executive Cover</div>
                <p className="text-neutral-400 leading-relaxed">
                  CyShield Security Investigation Report for {currentScan.scanId} with Verdict ({currentScan.verdict.toUpperCase()}) and Risk Score ({currentScan.riskScore.toFixed(3)}).
                </p>
              </div>

              <div className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-4 space-y-2">
                <div className="font-mono text-neutral-500">SLIDE 02</div>
                <div className="font-semibold text-white">Signals & Hash Evidence</div>
                <p className="text-neutral-400 leading-relaxed">
                  SHA-256 Digest ({currentScan.payloadHash.slice(0, 18)}...), Device Node ({currentScan.deviceFingerprint}), and {currentScan.totalSignalsCount} detected signal(s).
                </p>
              </div>

              <div className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-4 space-y-2">
                <div className="font-mono text-neutral-500">SLIDE 03</div>
                <div className="font-semibold text-white">AI Judge & Governance</div>
                <p className="text-neutral-400 leading-relaxed">
                  Gemini Judge boundary verification summary and CyShield Human-in-the-Loop final decision policy.
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Created Presentations List */}
        <div className="lg:col-span-5 border border-neutral-800 bg-neutral-950 rounded-xl p-6 space-y-4">
          <div className="border-b border-neutral-800 pb-4">
            <div className="text-xs font-mono text-neutral-400">GOOGLE WORKSPACE EXPORTS</div>
            <h2 className="text-lg font-bold text-white font-display">
              Generated Google Slides Decks ({createdDecks.length})
            </h2>
          </div>

          {createdDecks.length === 0 ? (
            <div className="py-10 text-center space-y-2 text-xs text-neutral-400">
              <Presentation className="w-7 h-7 text-neutral-600 mx-auto mb-2" aria-hidden="true" />
              <div className="text-neutral-300 font-medium">No presentations exported yet</div>
              <p className="max-w-xs mx-auto">
                Sign in with Google and click “Generate Google Slides Deck” to create a live presentation in your Google Slides account.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {createdDecks.map((deck) => (
                <div
                  key={deck.presentationId}
                  className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-3.5 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-white truncate">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                      <span className="truncate">{deck.title}</span>
                    </div>
                    <div className="text-[11px] font-mono text-neutral-400">
                      ID: {deck.presentationId.slice(0, 16)}... · {deck.createdAt}
                    </div>
                  </div>
                  <a
                    href={deck.url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md bg-white text-neutral-950 hover:bg-neutral-200 text-xs font-semibold whitespace-nowrap shrink-0"
                  >
                    <span>Open Deck</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </a>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
