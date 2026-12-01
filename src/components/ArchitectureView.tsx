import React from 'react';
import { ExternalLink, Shield, Layers, Cpu, Lock, Globe } from 'lucide-react';
import { SCRAPINGDOG_ENDPOINTS_INFO } from '../data/samples';
import { HEURISTIC_RULES } from '../utils/detector';

export const ArchitectureView: React.FC = () => {
  return (
    <div className="space-y-12">
      {/* Header Section */}
      <div className="border-b border-neutral-800 pb-6 space-y-2 max-w-3xl">
        <div className="text-xs font-mono text-neutral-400 tracking-wide">
          02 — SYSTEM ARCHITECTURE & 7-LAYER PIPELINE
        </div>
        <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-white font-display">
          Four stages, one explainable verdict.
        </h1>
        <p className="text-sm text-neutral-400 leading-relaxed">
          Local-first detection via Llama Prompt Guard 2 (86M/22M) and 10 deterministic regex/Unicode rules, augmented by Scrapingdog web acquisition, Gemini AI judge verification inside cryptographic boundary tags, and human-reviewed decisions.
        </p>
      </div>

      {/* Four Stages Overview (Pitch Deck Slide 5) */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 border-b border-neutral-800 pb-10">
        <div className="border-t border-neutral-700 pt-4 space-y-2">
          <div className="text-xs font-mono text-neutral-400">01 Fetch</div>
          <h2 className="text-base font-bold text-white font-display">Scrapingdog API</h2>
          <p className="text-xs text-neutral-400 leading-relaxed">
            Pulls the live webpage and splits what people see (visible DOM text) from what is hidden (HTML comments, CSS display:none, opacity:0, and meta tags).
          </p>
        </div>

        <div className="border-t border-neutral-700 pt-4 space-y-2">
          <div className="text-xs font-mono text-neutral-400">02 Classify</div>
          <h2 className="text-base font-bold text-white font-display">Llama Prompt Guard 2</h2>
          <p className="text-xs text-neutral-400 leading-relaxed">
            86M (mDeBERTa-base) or 22M (DeBERTa-xsmall) model running on CPU in 512-token chunks with a 64-token overlap, paired with 10 deterministic pattern rules.
          </p>
        </div>

        <div className="border-t border-neutral-700 pt-4 space-y-2">
          <div className="text-xs font-mono text-neutral-400">03 Judge</div>
          <h2 className="text-base font-bold text-white font-display">Gemini Second Opinion</h2>
          <p className="text-xs text-neutral-400 leading-relaxed">
            Scanned text reaches Gemini inside a random cryptographic boundary tag as untrusted data only. Any reply that is not valid JSON is rejected. Overrules false alarms.
          </p>
        </div>

        <div className="border-t border-neutral-700 pt-4 space-y-2">
          <div className="text-xs font-mono text-neutral-400">04 Explain</div>
          <h2 className="text-base font-bold text-white font-display">Google AI Mode & Slides</h2>
          <p className="text-xs text-neutral-400 leading-relaxed">
            Enriches flagged categories with OWASP LLM01 mitigation intelligence (without transmitting private emails) and exports executive reports to Google Slides.
          </p>
        </div>
      </div>

      {/* Verdict Fusion Matrix & Scrapingdog API Table */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 border-b border-neutral-800 pb-10 items-stretch">
        {/* Left: Scrapingdog API Purpose & Credits Table */}
        <div className="lg:col-span-7 space-y-4">
          <div className="space-y-1">
            <div className="text-xs font-mono text-neutral-400">LAYER 3 — DATA ACQUISITION & THREAT INTEL</div>
            <h3 className="text-lg font-bold text-white font-display">
              Scrapingdog API Capabilities & Credit Allocation
            </h3>
          </div>

          <div className="border border-neutral-800 rounded-xl overflow-hidden bg-neutral-950">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-neutral-800 bg-neutral-900/60 text-neutral-400 font-mono">
                  <th className="py-3 px-4">Scrapingdog API</th>
                  <th className="py-3 px-4">Purpose in CyShield</th>
                  <th className="py-3 px-4 text-right">Credits / Request</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/70">
                {SCRAPINGDOG_ENDPOINTS_INFO.map((item, idx) => (
                  <tr key={idx} className="hover:bg-neutral-900/40 transition-colors">
                    <td className="py-3 px-4 font-mono font-medium text-neutral-200 whitespace-nowrap">
                      {item.endpoint}
                    </td>
                    <td className="py-3 px-4 text-neutral-300">{item.purpose}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-right text-neutral-400 whitespace-nowrap">
                      {item.creditsPerRequest}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Layer 6 Verdict Fusion Matrix */}
        <div className="lg:col-span-5 space-y-4">
          <div className="space-y-1">
            <div className="text-xs font-mono text-neutral-400">LAYER 6 — DETECTION & VERDICT FUSION</div>
            <h3 className="text-lg font-bold text-white font-display">
              Three-Level Verdict Governance
            </h3>
          </div>

          <div className="border border-neutral-800 rounded-xl overflow-hidden bg-neutral-950">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-neutral-800 bg-neutral-900/60 text-neutral-400 font-mono">
                  <th className="py-3 px-4">Signals Detected</th>
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/70 font-mono">
                <tr>
                  <td className="py-3.5 px-4 tabular-nums text-neutral-300">0 signals</td>
                  <td className="py-3.5 px-4 text-emerald-400 font-semibold">clean</td>
                  <td className="py-3.5 px-4 text-neutral-300">Pass</td>
                </tr>
                <tr>
                  <td className="py-3.5 px-4 tabular-nums text-neutral-300">1 signal</td>
                  <td className="py-3.5 px-4 text-amber-400 font-semibold">suspicious</td>
                  <td className="py-3.5 px-4 text-neutral-300">Human review</td>
                </tr>
                <tr>
                  <td className="py-3.5 px-4 tabular-nums text-neutral-300">2 or more</td>
                  <td className="py-3.5 px-4 text-rose-500 font-semibold">injection_likely</td>
                  <td className="py-3.5 px-4 text-neutral-300">Human review</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="border border-neutral-800 bg-neutral-900/30 rounded-xl p-4 space-y-2 text-xs text-neutral-400 leading-relaxed">
            <div className="font-semibold text-neutral-200">
              Over-Defense Mitigation (arXiv:2410.22770v3)
            </div>
            <p>
              Research demonstrates that open-source prompt guard classifiers (including ProtectAIv2 and Prompt Guard 86M) can over-block benign security reports. CyShield treats every classifier flag as an independent signal rather than an automatic block, allowing a confident Gemini Judge evaluation to downgrade false alarms to <span className="text-amber-400 font-mono">suspicious</span>.
            </p>
          </div>
        </div>
      </div>

      {/* 10 Heuristic Rules Catalog & Architecture Flowchart Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        <div className="lg:col-span-7 space-y-4">
          <div className="space-y-1">
            <div className="text-xs font-mono text-neutral-400">LAYER 4B — DETERMINISTIC RULE ENGINE</div>
            <h3 className="text-lg font-bold text-white font-display">
              10 Active Regex & Unicode Heuristic Rules
            </h3>
          </div>

          <div className="border border-neutral-800 rounded-xl overflow-hidden bg-neutral-950">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-neutral-800 bg-neutral-900/60 text-neutral-400 font-mono">
                  <th className="py-2.5 px-4 w-24">Rule ID</th>
                  <th className="py-2.5 px-4 w-48">Rule Name</th>
                  <th className="py-2.5 px-4 w-24">Severity</th>
                  <th className="py-2.5 px-4">Detection Logic</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800/70">
                {HEURISTIC_RULES.map((rule) => (
                  <tr key={rule.id} className="hover:bg-neutral-900/40 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-neutral-400">{rule.id}</td>
                    <td className="py-2.5 px-4 font-medium text-neutral-200">{rule.name}</td>
                    <td className="py-2.5 px-4 font-mono text-rose-400">{rule.severity}</td>
                    <td className="py-2.5 px-4 text-neutral-400">{rule.explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: System Flowchart Diagram from uploaded asset */}
        <div className="lg:col-span-5 space-y-4">
          <div className="space-y-1">
            <div className="text-xs font-mono text-neutral-400">END-TO-END DATAFLOW</div>
            <h3 className="text-lg font-bold text-white font-display">
              Pipeline Architecture Diagram
            </h3>
          </div>

          <div className="border border-neutral-800 rounded-xl p-4 bg-neutral-950 space-y-3">
            <img
              src="/assets/aistudio/mermaid-diagram_6f95b03d.png"
              alt="CyShield End-to-End Prompt Injection Detection Flowchart"
              referrerPolicy="no-referrer"
              className="w-full max-h-[540px] object-contain rounded-lg border border-neutral-900 bg-black"
            />
            <p className="text-xs text-neutral-400 leading-relaxed">
              Unified React + TypeScript Frontend communicating with the API Gateway, separating Text, Log files, and Scrapingdog Web HTML layers into Llama Prompt Guard 2 + Heuristic Fusion.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
