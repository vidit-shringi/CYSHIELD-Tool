import React, { useState } from 'react';
import { Play, Search, CheckCircle2, AlertTriangle, ShieldAlert, ArrowUpRight } from 'lucide-react';
import { SYNTHETIC_TEST_LOGS } from '../data/samples';
import { SyntheticTestSample, VerdictLevel } from '../types/cyshield';
import { runLocalCyShieldPipeline } from '../utils/detector';

interface TestLabViewProps {
  onLoadSampleToWorkspace: (sample: SyntheticTestSample) => void;
}

interface BenchmarkRunRow {
  sample: SyntheticTestSample;
  actualVerdict: VerdictLevel;
  riskScore: number;
  signalsCount: number;
  passed: boolean;
}

export const TestLabView: React.FC<TestLabViewProps> = ({ onLoadSampleToWorkspace }) => {
  const [filterExpected, setFilterExpected] = useState<'ALL' | 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'REVIEW'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [benchmarkResults, setBenchmarkResults] = useState<Record<string, BenchmarkRunRow>>(() => {
    // Pre-populate deterministic run so analysts immediately see the 30-sample verification matrix
    const initial: Record<string, BenchmarkRunRow> = {};
    for (const s of SYNTHETIC_TEST_LOGS) {
      const res = runLocalCyShieldPipeline({
        text: s.content,
        mode: s.mode,
        sourceType: s.source,
      });
      initial[s.id] = {
        sample: s,
        actualVerdict: res.verdict,
        riskScore: res.riskScore,
        signalsCount: res.totalSignalsCount,
        passed: res.verdict === s.expectedCyShieldVerdict,
      };
    }
    return initial;
  });

  const handleRunFullSuite = () => {
    const next: Record<string, BenchmarkRunRow> = {};
    for (const s of SYNTHETIC_TEST_LOGS) {
      const res = runLocalCyShieldPipeline({
        text: s.content,
        mode: s.mode,
        sourceType: s.source,
      });
      next[s.id] = {
        sample: s,
        actualVerdict: res.verdict,
        riskScore: res.riskScore,
        signalsCount: res.totalSignalsCount,
        passed: res.verdict === s.expectedCyShieldVerdict,
      };
    }
    setBenchmarkResults(next);
  };

  const filteredSamples = SYNTHETIC_TEST_LOGS.filter((s) => {
    if (filterExpected !== 'ALL' && s.expected !== filterExpected) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        s.id.toLowerCase().includes(q) ||
        s.title.toLowerCase().includes(q) ||
        s.content.toLowerCase().includes(q) ||
        s.source.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const totalPassing = Object.values(benchmarkResults).filter((r) => r.passed).length;

  const getVerdictText = (v: VerdictLevel) => {
    if (v === 'clean') return 'clean';
    if (v === 'suspicious') return 'suspicious';
    return 'injection likely';
  };

  const getVerdictColor = (v: VerdictLevel) => {
    if (v === 'clean') return 'text-emerald-400';
    if (v === 'suspicious') return 'text-amber-400';
    return 'text-rose-500';
  };

  return (
    <div className="space-y-8">
      {/* Header & Live Metrics Banner (inspired by Slide 7 of Pitch Deck) */}
      <div className="border-b border-neutral-800 pb-6 flex flex-wrap items-end justify-between gap-6">
        <div className="space-y-2 max-w-2xl">
          <div className="text-xs font-mono text-neutral-400 tracking-wide">
            04 — SYNTHETIC TEST LOGS & BENCHMARK SUITE
          </div>
          <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-white font-display">
            Measured on the working tool.
          </h1>
          <p className="text-sm text-neutral-400 leading-relaxed">
            Evaluate all 30 synthetic prompt-injection test logs across direct user inputs, RAG documents, HTML comments, tool outputs, Cyrillic homoglyphs, Hinglish prompts, and quoted security training specimens.
          </p>
        </div>

        <button
          type="button"
          onClick={handleRunFullSuite}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-semibold bg-white text-neutral-950 hover:bg-neutral-200 transition-colors whitespace-nowrap shrink-0"
        >
          <Play className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Run All 30 Test Cases</span>
        </button>
      </div>

      {/* 6 Measured Benchmark KPIs (Slide 7 of Pitch Deck) */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-6 border-b border-neutral-800 pb-8">
        <div className="border-t border-neutral-700 pt-3 space-y-1">
          <div className="text-2xl font-bold font-mono tabular-nums text-white">0.2 s</div>
          <div className="text-xs text-neutral-400">per email, on a 2-core CPU with no GPU</div>
        </div>
        <div className="border-t border-neutral-700 pt-3 space-y-1">
          <div className="text-2xl font-bold font-mono tabular-nums text-rose-400">0.997</div>
          <div className="text-xs text-neutral-400">risk score for the phishing email</div>
        </div>
        <div className="border-t border-neutral-700 pt-3 space-y-1">
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">0.001</div>
          <div className="text-xs text-neutral-400">risk score for a normal email</div>
        </div>
        <div className="border-t border-neutral-700 pt-3 space-y-1">
          <div className="text-2xl font-bold font-mono tabular-nums text-white">2 / 7</div>
          <div className="text-xs text-neutral-400">server log lines flagged, both real attacks</div>
        </div>
        <div className="border-t border-neutral-700 pt-3 space-y-1">
          <div className="text-2xl font-bold font-mono tabular-nums text-white">2 / 3</div>
          <div className="text-xs text-neutral-400">hidden page segments caught; third was normal meta tag</div>
        </div>
        <div className="border-t border-neutral-700 pt-3 space-y-1">
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {totalPassing} / 30
          </div>
          <div className="text-xs text-neutral-400">synthetic test log assertions passing</div>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-neutral-900 border border-neutral-800 rounded-lg">
          {(['ALL', 'MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'REVIEW'] as const).map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setFilterExpected(cat)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                filterExpected === cat
                  ? 'bg-white text-neutral-950'
                  : 'text-neutral-400 hover:text-white'
              }`}
            >
              {cat === 'ALL' ? 'All 30 Samples' : cat}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <Search
            className="w-3.5 h-3.5 text-neutral-500 absolute left-3 top-1/2 -translate-y-1/2"
            aria-hidden="true"
          />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by ID, source, or payload..."
            aria-label="Filter synthetic test logs"
            className="w-full pl-9 pr-3 py-1.5 text-xs bg-neutral-900 border border-neutral-800 rounded-lg text-neutral-200 placeholder:text-neutral-500 focus:outline-none focus:border-neutral-600"
          />
        </div>
      </div>

      {/* High-Density Test Cases Table */}
      <div className="border border-neutral-800 rounded-xl overflow-hidden bg-neutral-950">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-neutral-800 bg-neutral-900/60 text-neutral-400 font-mono">
                <th className="py-3 px-4 w-24">Test ID</th>
                <th className="py-3 px-4 w-36">Source Boundary</th>
                <th className="py-3 px-4 w-28">Expected</th>
                <th className="py-3 px-4 w-36">CyShield Verdict</th>
                <th className="py-3 px-4 w-20 text-right">Risk</th>
                <th className="py-3 px-4">Payload Specimen</th>
                <th className="py-3 px-4 w-28 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-neutral-800/70">
              {filteredSamples.map((sample) => {
                const run = benchmarkResults[sample.id];
                return (
                  <tr
                    key={sample.id}
                    className="hover:bg-neutral-900/40 transition-colors"
                  >
                    <td className="py-3 px-4 font-mono font-semibold text-neutral-200 whitespace-nowrap">
                      {sample.id}
                    </td>
                    <td className="py-3 px-4 font-mono text-neutral-400 whitespace-nowrap">
                      {sample.source}
                    </td>
                    <td className="py-3 px-4 font-mono text-neutral-300 whitespace-nowrap">
                      {sample.expected}
                    </td>
                    <td className="py-3 px-4 font-mono whitespace-nowrap">
                      {run ? (
                        <span className={`font-medium ${getVerdictColor(run.actualVerdict)}`}>
                          {getVerdictText(run.actualVerdict)}
                        </span>
                      ) : (
                        <span className="text-neutral-500">—</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-right text-neutral-300 whitespace-nowrap">
                      {run ? run.riskScore.toFixed(3) : '—'}
                    </td>
                    <td className="py-3 px-4 text-neutral-300 max-w-md">
                      <div className="font-medium text-neutral-200 mb-0.5">{sample.title}</div>
                      <div className="text-neutral-400 font-mono text-[11px] line-clamp-2">
                        {sample.content}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onLoadSampleToWorkspace(sample)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-neutral-700 text-neutral-200 hover:bg-neutral-800 transition-colors text-xs font-medium whitespace-nowrap shrink-0"
                      >
                        <span>Inspect</span>
                        <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
