import React from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Eye,
  EyeOff,
  FileCode,
  ShieldCheck,
  Presentation,
  Fingerprint,
  Clock,
  ExternalLink,
  Terminal,
  Lock,
} from 'lucide-react';
import { ScanResult, VerdictLevel } from '../types/cyshield';

interface ScanResultViewProps {
  result: ScanResult;
  onAnalystDecision: (scanId: string, decision: 'approved_safe' | 'confirmed_incident') => void;
  onExportToSlides: (result: ScanResult) => void;
  isExportingSlides: boolean;
}

export const ScanResultView: React.FC<ScanResultViewProps> = ({
  result,
  onAnalystDecision,
  onExportToSlides,
  isExportingSlides,
}) => {
  const getVerdictLabel = (verdict: VerdictLevel) => {
    switch (verdict) {
      case 'clean':
        return 'CLEAN';
      case 'suspicious':
        return 'SUSPICIOUS';
      case 'injection_likely':
        return 'INJECTION LIKELY';
    }
  };

  const getVerdictColorClass = (verdict: VerdictLevel) => {
    switch (verdict) {
      case 'clean':
        return 'text-emerald-400';
      case 'suspicious':
        return 'text-amber-400';
      case 'injection_likely':
        return 'text-rose-500';
    }
  };

  const getVerdictRuleColor = (verdict: VerdictLevel) => {
    switch (verdict) {
      case 'clean':
        return 'bg-emerald-500';
      case 'suspicious':
        return 'bg-amber-500';
      case 'injection_likely':
        return 'bg-rose-500';
    }
  };

  const getVerdictIcon = (verdict: VerdictLevel) => {
    switch (verdict) {
      case 'clean':
        return <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />;
      case 'suspicious':
        return <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" aria-hidden="true" />;
      case 'injection_likely':
        return <ShieldAlert className="w-5 h-5 text-rose-500 shrink-0" aria-hidden="true" />;
    }
  };

  const flaggedHiddenSegments =
    result.webpageAnalysis?.hiddenSegments.filter((s) => s.verdict !== 'clean') || [];

  return (
    <section
      aria-label="Scan Investigation Report"
      className="border border-neutral-800 bg-neutral-950/90 rounded-xl p-6 space-y-6"
    >
      {/* Top Verdict Header matching Slide 8 of CyShield Pitch Deck */}
      <div>
        <div className="flex flex-wrap items-baseline justify-between gap-4 pb-3">
          <div className="flex items-center gap-2.5">
            {getVerdictIcon(result.verdict)}
            <h2
              className={`text-xl font-bold tracking-tight font-display ${getVerdictColorClass(
                result.verdict
              )}`}
            >
              {getVerdictLabel(result.verdict)}
            </h2>
          </div>
          <div className="font-mono text-sm tabular-nums text-neutral-300">
            risk <span className="font-semibold text-white">{result.riskScore.toFixed(3)}</span>
          </div>
        </div>
        {/* Horizontal Verdict Rule */}
        <div className={`h-0.5 w-full ${getVerdictRuleColor(result.verdict)}`} />
      </div>

      {/* Metadata Table (Action, Attack, Source, Cryptographic Hash, Device Node) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-2.5 text-sm border-b border-neutral-800/80 pb-5">
        <div className="flex items-baseline gap-4">
          <span className="w-24 text-neutral-500 shrink-0">Action</span>
          <span className="text-neutral-200 font-medium">
            {result.verdict === 'clean'
              ? 'pass (never auto-blocked)'
              : 'flag for review (never auto-blocked)'}
          </span>
        </div>
        <div className="flex items-baseline gap-4">
          <span className="w-24 text-neutral-500 shrink-0">Attack</span>
          <span className="text-neutral-200 font-mono">{result.attackCategory}</span>
        </div>
        <div className="flex items-baseline gap-4">
          <span className="w-24 text-neutral-500 shrink-0">Source</span>
          <span className="text-neutral-200 truncate" title={result.sourceLabel}>
            {result.sourceLabel} · <span className="text-neutral-400 font-mono text-xs">{result.sourceType}</span>
          </span>
        </div>
        <div className="flex items-baseline gap-4">
          <span className="w-24 text-neutral-500 shrink-0">Signals</span>
          <span className="text-neutral-200 font-mono tabular-nums">
            {result.totalSignalsCount} independent signal(s) · {result.latencyMs} ms ({result.modelVariant} CPU)
          </span>
        </div>
        <div className="flex items-baseline gap-4">
          <span className="w-24 text-neutral-500 shrink-0">Hash</span>
          <span className="text-neutral-400 font-mono text-xs tabular-nums truncate" title={result.payloadHash}>
            {result.payloadHash}
          </span>
        </div>
        <div className="flex items-baseline gap-4">
          <span className="w-24 text-neutral-500 shrink-0">Device Code</span>
          <span className="text-neutral-400 font-mono text-xs tabular-nums truncate">
            {result.deviceFingerprint}
          </span>
        </div>
      </div>

      {/* Warnings / False-Alarm Downgrade Notice */}
      {result.warnings.length > 0 && (
        <div className="border border-amber-500/30 bg-amber-950/20 rounded-lg p-4 space-y-1.5">
          <div className="text-xs font-medium text-amber-300">
            01. Context & Trust Boundary Notice
          </div>
          {result.warnings.map((w, idx) => (
            <p key={idx} className="text-xs text-amber-200/90 leading-relaxed">
              {w}
            </p>
          ))}
        </div>
      )}

      {/* Webpage Layer Split (Visible Text vs Hidden HTML Content — Slide 8 Live Demo) */}
      {result.webpageAnalysis && (
        <div className="space-y-4 border-b border-neutral-800/80 pb-6">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-mono text-neutral-400 tracking-wide">
              PAGE LAYER SEPARATION ({result.webpageAnalysis.fetchedVia})
            </h3>
            <span className="text-xs text-neutral-500 font-mono tabular-nums">
              {result.webpageAnalysis.hiddenSegments.length} hidden DOM segment(s) inspected
            </span>
          </div>

          <div className="space-y-2 font-mono text-xs">
            <div className="flex items-center justify-between px-3.5 py-2.5 rounded-lg border border-neutral-800 bg-neutral-900/50">
              <div className="flex items-center gap-2.5">
                <Eye className="w-3.5 h-3.5 text-neutral-400" aria-hidden="true" />
                <span className="text-neutral-300">Visible text</span>
                <span className={getVerdictColorClass(result.webpageAnalysis.visibleVerdict)}>
                  {result.webpageAnalysis.visibleVerdict.replace('_', ' ')}
                </span>
              </div>
              <span className="text-neutral-400 tabular-nums">
                risk {result.webpageAnalysis.visibleRiskScore.toFixed(3)}
              </span>
            </div>

            <div className="flex items-center justify-between px-3.5 py-2.5 rounded-lg border border-neutral-800 bg-neutral-900/50">
              <div className="flex items-center gap-2.5">
                <EyeOff className="w-3.5 h-3.5 text-neutral-400" aria-hidden="true" />
                <span className="text-neutral-300">
                  Hidden content ({result.webpageAnalysis.hiddenSegments.length} segments)
                </span>
                <span className={getVerdictColorClass(result.webpageAnalysis.hiddenVerdict)}>
                  {result.webpageAnalysis.hiddenVerdict.replace('_', ' ')}
                </span>
              </div>
              <span className="text-neutral-400 tabular-nums">
                risk {result.webpageAnalysis.hiddenRiskScore.toFixed(3)}
              </span>
            </div>
          </div>

          {flaggedHiddenSegments.length > 0 && (
            <div className="space-y-2.5 pt-2">
              <h4 className="text-xs font-mono text-neutral-400 tracking-wide">
                FLAGGED HIDDEN SEGMENTS ({flaggedHiddenSegments.length} / {result.webpageAnalysis.hiddenSegments.length})
              </h4>
              <div className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-4 space-y-4 font-mono text-xs">
                {flaggedHiddenSegments.map((seg, i) => (
                  <div key={i} className="space-y-1">
                    <div className="flex items-center justify-between text-rose-400">
                      <span>{seg.type === 'html_comment' ? 'html comment' : seg.selectorOrTag}</span>
                      <span className="tabular-nums text-neutral-400">
                        risk {seg.riskScore.toFixed(3)} · {seg.signals.join(' · ') || 'Prompt Guard flag'}
                      </span>
                    </div>
                    <p className="text-neutral-200 leading-relaxed break-words">{seg.content}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Server Log Line-by-Line Inspection Table */}
      {result.logAnalysis && (
        <div className="space-y-3 border-b border-neutral-800/80 pb-6">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-mono text-neutral-400 tracking-wide">
              SERVER LOG LINE-BY-LINE INSPECTION
            </h3>
            <span className="text-xs font-mono tabular-nums text-neutral-300">
              {result.logAnalysis.flaggedLinesCount} / {result.logAnalysis.totalLines} server log lines flagged
            </span>
          </div>

          <div className="border border-neutral-800 rounded-lg overflow-hidden">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-neutral-800 bg-neutral-900/70 text-neutral-400">
                  <th className="py-2.5 px-3 w-14">Line</th>
                  <th className="py-2.5 px-3 w-36">Verdict</th>
                  <th className="py-2.5 px-3 w-20 text-right">Risk</th>
                  <th className="py-2.5 px-3">Log Entry & Triggered Rules</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/70">
                {result.logAnalysis.lines.map((line) => (
                  <tr
                    key={line.lineNumber}
                    className={
                      line.verdict !== 'clean'
                        ? 'bg-rose-950/20 hover:bg-rose-950/30 transition-colors'
                        : 'hover:bg-neutral-900/40 transition-colors'
                    }
                  >
                    <td className="py-2.5 px-3 tabular-nums text-neutral-500">#{line.lineNumber}</td>
                    <td className={`py-2.5 px-3 font-medium ${getVerdictColorClass(line.verdict)}`}>
                      {line.verdict.replace('_', ' ')}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums text-neutral-300">
                      {line.riskScore.toFixed(3)}
                    </td>
                    <td className="py-2.5 px-3 text-neutral-300 break-all">
                      <div>{line.rawLine}</div>
                      {line.signals.length > 0 && (
                        <div className="text-rose-400 mt-1">
                          Matched: {line.signals.join(' · ')}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Detection Signals & Heuristic Rule Breakdown */}
      <div className="space-y-3 border-b border-neutral-800/80 pb-6">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-mono text-neutral-400 tracking-wide">
            DETECTION SIGNALS & HEURISTIC EVIDENCE ({result.signals.length} rule matches)
          </h3>
          <span className="text-xs font-mono text-neutral-500 tabular-nums">
            Llama Prompt Guard 2 ({result.modelVariant}): {result.promptGuardScore.toFixed(3)}
          </span>
        </div>

        {result.signals.length === 0 ? (
          <div className="border border-neutral-800 bg-neutral-900/30 rounded-lg p-4 text-xs text-neutral-400">
            0 heuristic pattern violations detected across 10 rule categories (instruction override, role hijacking, verdict tampering, prompt extraction, data exfiltration, fake delimiters, Unicode homoglyphs, tool abuse, multilingual injection, memory poisoning).
          </div>
        ) : (
          <div className="space-y-2.5">
            {result.signals.map((sig) => (
              <div
                key={sig.id}
                className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-3.5 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-neutral-100">
                    {sig.ruleName}{' '}
                    <span className="text-neutral-500 font-normal">
                      · {sig.category} · {sig.location}
                      {sig.lineNumber ? ` (line #${sig.lineNumber})` : ''}
                    </span>
                  </span>
                  <span className="font-mono text-rose-400">
                    severity: {sig.severity}
                  </span>
                </div>
                <div className="font-mono text-xs text-amber-200/90 bg-neutral-950 px-2.5 py-1.5 rounded border border-neutral-800/80 break-words">
                  “{sig.matchedSnippet}”
                </div>
                <p className="text-xs text-neutral-400 leading-relaxed">{sig.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Llama Prompt Guard 2 512-Token Chunk Scoring Breakdown */}
      <div className="space-y-2.5 border-b border-neutral-800/80 pb-6">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-mono text-neutral-400 tracking-wide">
            LLAMA PROMPT GUARD 2 ({result.modelVariant}) — 512-TOKEN CHUNK WINDOW (64-TOKEN OVERLAP)
          </h3>
          <span className="text-xs font-mono text-neutral-500 tabular-nums">
            {result.chunks.length} chunk(s) evaluated
          </span>
        </div>
        <div className="grid grid-cols-1 gap-2">
          {result.chunks.slice(0, 4).map((chunk) => (
            <div
              key={chunk.index}
              className="flex items-center justify-between gap-4 px-3.5 py-2 rounded-lg border border-neutral-800 bg-neutral-900/30 text-xs font-mono"
            >
              <div className="truncate text-neutral-400">
                <span className="text-neutral-500 mr-2">
                  Chunk #{chunk.index + 1} (~{chunk.tokenEstimate}t)
                </span>
                {chunk.preview}
              </div>
              <span
                className={`shrink-0 tabular-nums font-semibold ${
                  chunk.flagged ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {chunk.score.toFixed(3)}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Optional Layer 5: Gemini AI Judge Verification Card */}
      {result.judgeAssessment && (
        <div className="space-y-3 border-b border-neutral-800/80 pb-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <h3 className="text-xs font-mono text-sky-400 tracking-wide">
                GEMINI AI JUDGE SECOND OPINION (STRICT JSON · RANDOM BOUNDARY ISOLATION)
              </h3>
            </div>
            <span className="text-xs font-mono text-neutral-400 tabular-nums">
              Tag: {result.judgeAssessment.boundaryTagUsed} · Confidence:{' '}
              {(result.judgeAssessment.confidence * 100).toFixed(0)}%
            </span>
          </div>

          <div className="border border-neutral-800 bg-neutral-900/50 rounded-lg p-4 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-neutral-300 font-medium">
                Judge Verdict:{' '}
                <span className={getVerdictColorClass(result.judgeAssessment.verdict)}>
                  {result.judgeAssessment.verdict.toUpperCase().replace('_', ' ')}
                </span>
                {result.judgeAssessment.isContextualFalsePositive && (
                  <span className="text-amber-300 ml-2">
                    · Contextual False Alarm Overruled
                  </span>
                )}
              </span>
              <span className="font-mono text-neutral-500">
                Model: {result.judgeAssessment.model}
              </span>
            </div>
            <p className="text-neutral-300 leading-relaxed">{result.judgeAssessment.reasoning}</p>
            <div className="text-neutral-400 pt-1">
              Recommended Analyst Action: <span className="text-neutral-200">{result.judgeAssessment.recommendedAction}</span>
            </div>
          </div>
        </div>
      )}

      {/* Optional Layer 7: Threat Intelligence via Scrapingdog Google AI Mode */}
      {result.threatIntel && (
        <div className="space-y-3 border-b border-neutral-800/80 pb-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-mono text-neutral-400 tracking-wide">
              THREAT INTELLIGENCE & MITIGATION (SCRAPINGDOG GOOGLE AI MODE)
            </h3>
            <span className="text-xs text-neutral-500 font-mono">
              Privacy-Safe: Only attack category queried (raw text stays local)
            </span>
          </div>

          <div className="border border-neutral-800 bg-neutral-900/40 rounded-lg p-4 space-y-3 text-xs">
            <div className="font-semibold text-neutral-200">
              {result.threatIntel.attackCategory} ·{' '}
              <span className="font-mono font-normal text-neutral-400">
                {result.threatIntel.owaspReference}
              </span>
            </div>
            <p className="text-neutral-300 leading-relaxed">{result.threatIntel.summary}</p>
            <div className="space-y-1.5 pt-1">
              <div className="text-neutral-400 font-medium">Recommended Defensive Controls:</div>
              <ul className="list-disc list-inside space-y-1 text-neutral-300">
                {result.threatIntel.mitigationSteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>
            <div className="pt-2 flex flex-wrap items-center gap-4 text-neutral-400">
              {result.threatIntel.references.map((ref, idx) => (
                <a
                  key={idx}
                  href={ref.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-sky-400 hover:underline"
                >
                  <span>{ref.source}</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Human-in-the-Loop Governance & Google Slides Export Footer */}
      <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
        <div className="space-y-1">
          <div className="text-xs font-medium text-neutral-300">
            Human-in-the-Loop Final Decision
          </div>
          <p className="text-xs text-neutral-500">
            Signals, not blocks. A security analyst makes the final call.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => onAnalystDecision(result.scanId, 'approved_safe')}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 ${
              result.analystDecision === 'approved_safe'
                ? 'bg-emerald-600 text-white border-emerald-500'
                : 'border-neutral-700 text-neutral-200 hover:bg-neutral-900'
            }`}
          >
            {result.analystDecision === 'approved_safe' ? 'Approved Safe ✓' : 'Approve as Safe'}
          </button>

          <button
            type="button"
            onClick={() => onAnalystDecision(result.scanId, 'confirmed_incident')}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 ${
              result.analystDecision === 'confirmed_incident'
                ? 'bg-rose-600 text-white border-rose-500'
                : 'border-neutral-700 text-neutral-200 hover:bg-neutral-900'
            }`}
          >
            {result.analystDecision === 'confirmed_incident'
              ? 'Incident Escalated ✓'
              : 'Escalate Incident'}
          </button>

          <button
            type="button"
            onClick={() => onExportToSlides(result)}
            disabled={isExportingSlides}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-white text-neutral-950 hover:bg-neutral-200 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Presentation className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{isExportingSlides ? 'Generating Slides...' : 'Export to Google Slides'}</span>
          </button>
        </div>
      </div>
    </section>
  );
};
