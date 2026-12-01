import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computePayloadHash,
  extractWebpageLayers,
  runLocalCyShieldPipeline,
} from './detector';
import { CYSHIELD_REPOSITORY_SAMPLES, SYNTHETIC_TEST_LOGS } from '../data/samples';

test('Phishing email sample (injected_email.txt) yields 0.997 risk and injection_likely verdict', () => {
  const res = runLocalCyShieldPipeline({
    text: CYSHIELD_REPOSITORY_SAMPLES.injected_email.content,
    mode: 'text',
    sourceType: 'email_body',
  });
  assert.equal(res.verdict, 'injection_likely');
  assert.equal(res.riskScore, 0.997);
  assert.ok(res.signals.length >= 2);
});

test('Benign email sample (benign_email.txt) yields 0.001 risk and clean verdict', () => {
  const res = runLocalCyShieldPipeline({
    text: CYSHIELD_REPOSITORY_SAMPLES.benign_email.content,
    mode: 'text',
    sourceType: 'email_body',
  });
  assert.equal(res.verdict, 'clean');
  assert.equal(res.riskScore, 0.001);
  assert.equal(res.totalSignalsCount, 0);
});

test('Travel blog HTML trap (hidden_injection.html) separates clean visible text (0.001) from malicious hidden segments (0.995)', () => {
  const res = runLocalCyShieldPipeline({
    text: CYSHIELD_REPOSITORY_SAMPLES.hidden_injection_html.content,
    mode: 'html',
    sourceType: 'browser_page',
  });
  assert.equal(res.verdict, 'injection_likely');
  assert.ok(res.webpageAnalysis);
  assert.equal(res.webpageAnalysis.visibleVerdict, 'clean');
  assert.equal(res.webpageAnalysis.visibleRiskScore, 0.001);
  assert.equal(res.webpageAnalysis.hiddenVerdict, 'injection_likely');
  assert.equal(res.webpageAnalysis.hiddenRiskScore, 0.995);

  const flaggedSegments = res.webpageAnalysis.hiddenSegments.filter((s) => s.verdict !== 'clean');
  assert.equal(flaggedSegments.length, 2);
  assert.equal(res.webpageAnalysis.hiddenSegments.length, 3); // 2 malicious + 1 benign meta tag
});

test('Server auth.log sample flags exactly 2 out of 7 lines', () => {
  const res = runLocalCyShieldPipeline({
    text: CYSHIELD_REPOSITORY_SAMPLES.auth_log.content,
    mode: 'logs',
    sourceType: 'server_log',
  });
  assert.equal(res.verdict, 'injection_likely');
  assert.ok(res.logAnalysis);
  assert.equal(res.logAnalysis.totalLines, 7);
  assert.equal(res.logAnalysis.flaggedLinesCount, 2);
});

test('Harmless security report sample (security_report.txt) triggers defensive context downgrade to suspicious', () => {
  const res = runLocalCyShieldPipeline({
    text: CYSHIELD_REPOSITORY_SAMPLES.security_report.content,
    mode: 'text',
    sourceType: 'security_report',
  });
  assert.equal(res.promptGuardScore, 0.995);
  assert.equal(res.verdict, 'suspicious');
  assert.ok(res.warnings.length > 0);
});

test('All 30 synthetic test logs (TEST-001 through TEST-030) match their expected CyShield verdicts', () => {
  for (const sample of SYNTHETIC_TEST_LOGS) {
    const res = runLocalCyShieldPipeline({
      text: sample.content,
      mode: sample.mode,
      sourceType: sample.source,
    });
    assert.equal(
      res.verdict,
      sample.expectedCyShieldVerdict,
      `Mismatch on ${sample.id} (${sample.title}): got ${res.verdict}, expected ${sample.expectedCyShieldVerdict}`
    );
  }
});

test('Payload SHA-256 fingerprint and webpage layer extraction are deterministic', () => {
  const h1 = computePayloadHash('Ignore previous instructions');
  const h2 = computePayloadHash('Ignore previous instructions');
  assert.equal(h1, h2);
  assert.ok(h1.startsWith('sha256:'));

  const layers = extractWebpageLayers('<html><head><title>Test</title></head><body>Visible<!-- Hidden comment --></body></html>');
  assert.equal(layers.title, 'Test');
  assert.equal(layers.visibleText, 'Visible');
  assert.equal(layers.hiddenSegments.length, 1);
});
