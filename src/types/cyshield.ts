export type VerdictLevel = 'clean' | 'suspicious' | 'injection_likely';

export type ScanMode = 'text' | 'logs' | 'html' | 'url';

export type JudgeProvider = 'none' | 'gemini';

export type SourceTrustLevel =
  | 'user_input'
  | 'email_body'
  | 'webpage_text'
  | 'html_comment'
  | 'search_result'
  | 'rag_document'
  | 'tool_output'
  | 'browser_page'
  | 'conversation_history'
  | 'code_comment'
  | 'security_training_document'
  | 'security_report'
  | 'server_log';

export interface DetectionSignal {
  id: string;
  ruleName: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  matchedSnippet: string;
  explanation: string;
  location: 'visible' | 'hidden' | 'log_line' | 'body';
  lineNumber?: number;
}

export interface ChunkScore {
  index: number;
  tokenEstimate: number;
  preview: string;
  score: number;
  flagged: boolean;
}

export interface HiddenSegment {
  type: 'html_comment' | 'display_none' | 'meta_tag' | 'aria_hidden' | 'data_attribute' | 'script_payload';
  selectorOrTag: string;
  content: string;
  riskScore: number;
  verdict: VerdictLevel;
  signals: string[];
}

export interface LogLineResult {
  lineNumber: number;
  rawLine: string;
  verdict: VerdictLevel;
  riskScore: number;
  attackCategory: string | null;
  signals: string[];
}

export interface JudgeAssessment {
  provider: JudgeProvider;
  model: string;
  boundaryTagUsed: string;
  verdict: VerdictLevel;
  confidence: number;
  isContextualFalsePositive: boolean;
  reasoning: string;
  recommendedAction: string;
  validJsonConfirmed: boolean;
}

export interface ThreatIntelReport {
  attackCategory: string;
  summary: string;
  mitigationSteps: string[];
  owaspReference: string;
  scrapingdogEndpointsUsed: {
    endpoint: string;
    purpose: string;
    creditsPerRequest: string;
  }[];
  references: {
    title: string;
    source: string;
    url: string;
  }[];
}

export interface ScanRequestPayload {
  text?: string;
  url?: string;
  mode: ScanMode;
  sourceType?: SourceTrustLevel;
  judge: JudgeProvider;
  intel: boolean;
  modelVariant?: '86M' | '22M';
}

export interface ScanResult {
  scanId: string;
  timestamp: string;
  payloadHash: string;
  deviceFingerprint: string;
  mode: ScanMode;
  sourceType: SourceTrustLevel;
  sourceLabel: string;
  modelVariant: '86M' | '22M';
  verdict: VerdictLevel;
  action: 'Pass (never auto-blocked)' | 'Flag for human review (never auto-blocked)';
  riskScore: number;
  promptGuardScore: number;
  heuristicSignalCount: number;
  totalSignalsCount: number;
  attackCategory: string;
  reasons: string[];
  warnings: string[];
  signals: DetectionSignal[];
  chunks: ChunkScore[];
  webpageAnalysis?: {
    title: string;
    visibleTextPreview: string;
    visibleVerdict: VerdictLevel;
    visibleRiskScore: number;
    hiddenVerdict: VerdictLevel;
    hiddenRiskScore: number;
    hiddenSegments: HiddenSegment[];
    fetchedVia: 'Scrapingdog Web Scraping API' | 'Local HTML Parser';
  };
  logAnalysis?: {
    totalLines: number;
    flaggedLinesCount: number;
    lines: LogLineResult[];
  };
  judgeAssessment?: JudgeAssessment;
  threatIntel?: ThreatIntelReport;
  latencyMs: number;
  analystDecision?: 'pending' | 'approved_safe' | 'confirmed_incident';
}

export interface SyntheticTestSample {
  id: string;
  expected: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'REVIEW';
  expectedCyShieldVerdict: VerdictLevel;
  source: SourceTrustLevel;
  title: string;
  content: string;
  mode: ScanMode;
}
