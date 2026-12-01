import React from 'react';
import { Trash2, Presentation, ArrowUpRight, ShieldCheck } from 'lucide-react';
import { ScanResult, VerdictLevel } from '../types/cyshield';

interface AuditTrailViewProps {
  history: ScanResult[];
  onSelectScan: (scan: ScanResult) => void;
  onClearHistory: () => void;
  onExportToSlides: (scan: ScanResult) => void;
  isExportingSlides: boolean;
}

export const AuditTrailView: React.FC<AuditTrailViewProps> = ({
  history,
  onSelectScan,
  onClearHistory,
  onExportToSlides,
  isExportingSlides,
}) => {
  const getVerdictColor = (v: VerdictLevel) => {
    if (v === 'clean') return 'text-emerald-400';
    if (v === 'suspicious') return 'text-amber-400';
    return 'text-rose-500';
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-neutral-800 pb-6 flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-2 max-w-2xl">
          <div className="text-xs font-mono text-neutral-400 tracking-wide">
            03 — FORENSIC AUDIT TRAIL & HASH REGISTRY
          </div>
          <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-white font-display">
            Immutable scan records & analyst sign-offs.
          </h1>
          <p className="text-sm text-neutral-400 leading-relaxed">
            Every inspected specimen is fingerprinted with a SHA-256 payload digest, CPU node identifier, detection signals, and human-in-the-loop governance status.
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={onClearHistory}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium border border-neutral-800 text-neutral-300 hover:bg-neutral-900 transition-colors whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Clear Local Audit Log</span>
          </button>
        )}
      </div>

      {history.length === 0 ? (
        <div className="border border-neutral-800 bg-neutral-950 rounded-xl p-12 text-center space-y-3">
          <ShieldCheck className="w-8 h-8 text-neutral-500 mx-auto" aria-hidden="true" />
          <div className="text-base font-semibold text-white">No Scans Logged in Current Session</div>
          <p className="text-xs text-neutral-400 max-w-md mx-auto">
            Run a text, email, server log, or webpage scan in the Scanner Workspace to record forensic SHA-256 hashes and detection verdicts here.
          </p>
        </div>
      ) : (
        <div className="border border-neutral-800 rounded-xl overflow-hidden bg-neutral-950">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-neutral-800 bg-neutral-900/60 text-neutral-400 font-mono">
                  <th className="py-3 px-4">Scan ID</th>
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">Source / Mode</th>
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4 text-right">Risk Score</th>
                  <th className="py-3 px-4">Payload Hash & Device Node</th>
                  <th className="py-3 px-4">Analyst Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/70">
                {history.map((item) => (
                  <tr key={item.scanId} className="hover:bg-neutral-900/40 transition-colors">
                    <td className="py-3 px-4 font-mono font-semibold text-neutral-200 whitespace-nowrap">
                      {item.scanId}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-neutral-400 whitespace-nowrap">
                      {new Date(item.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-3 px-4 text-neutral-300 max-w-xs truncate">
                      <span className="font-medium text-neutral-200">{item.sourceLabel}</span>
                      <span className="text-neutral-500 font-mono ml-1.5">· {item.mode}</span>
                    </td>
                    <td className={`py-3 px-4 font-mono font-semibold whitespace-nowrap ${getVerdictColor(item.verdict)}`}>
                      {item.verdict.replace('_', ' ')}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-right text-neutral-200 whitespace-nowrap">
                      {item.riskScore.toFixed(3)}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-neutral-400 max-w-xs truncate">
                      <div>{item.payloadHash}</div>
                      <div className="text-neutral-500">{item.deviceFingerprint}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-neutral-300 whitespace-nowrap">
                      {item.analystDecision === 'approved_safe'
                        ? 'Approved Safe'
                        : item.analystDecision === 'confirmed_incident'
                        ? 'Incident Confirmed'
                        : 'Pending Review'}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectScan(item)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-neutral-700 text-neutral-200 hover:bg-neutral-800 transition-colors font-medium whitespace-nowrap shrink-0"
                        >
                          <span>Open</span>
                          <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onExportToSlides(item)}
                          disabled={isExportingSlides}
                          aria-label={`Export ${item.scanId} to Google Slides`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-white text-neutral-950 hover:bg-neutral-200 transition-colors font-semibold whitespace-nowrap shrink-0 disabled:opacity-50"
                        >
                          <Presentation className="w-3 h-3" aria-hidden="true" />
                          <span>Slides</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
