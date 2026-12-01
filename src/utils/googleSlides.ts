import { initializeApp } from 'firebase/app';
import {
  getAuth,
  signInWithPopup,
  GoogleAuthProvider,
  onAuthStateChanged,
  User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';
import { ScanResult } from '../types/cyshield';

export const SCOPES = [
  'https://www.googleapis.com/auth/presentations',
];

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of SCOPES) {
  provider.addScope(scope);
}

let isSigningIn = false;
// In-memory access token cache (mandatory per workspace-integration skill: never store in localStorage/sessionStorage)
let cachedAccessToken: string | null = null;

export const initAuth = (
  onAuthSuccess?: (user: User, token: string) => void,
  onAuthFailure?: () => void
) => {
  return onAuthStateChanged(auth, async (user: User | null) => {
    if (user) {
      if (cachedAccessToken) {
        if (onAuthSuccess) onAuthSuccess(user, cachedAccessToken);
      } else if (!isSigningIn) {
        cachedAccessToken = null;
        if (onAuthFailure) onAuthFailure();
      }
    } else {
      cachedAccessToken = null;
      if (onAuthFailure) onAuthFailure();
    }
  });
};

export const googleSignIn = async (): Promise<{ user: User; accessToken: string } | null> => {
  try {
    isSigningIn = true;
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Failed to obtain Google OAuth access token from Firebase Auth.');
    }

    cachedAccessToken = credential.accessToken;
    return { user: result.user, accessToken: cachedAccessToken };
  } catch (error) {
    console.error('Google Sign-In error:', error);
    throw error;
  } finally {
    isSigningIn = false;
  }
};

export const getAccessToken = async (): Promise<string | null> => {
  return cachedAccessToken;
};

export const logout = async () => {
  await auth.signOut();
  cachedAccessToken = null;
};

/**
 * Creates a formatted multi-slide CyShield Executive Investigation Presentation in the user's Google Slides
 */
export async function createCyShieldSlidesPresentation(
  scan: ScanResult,
  accessToken: string
): Promise<{ presentationId: string; title: string; url: string }> {
  const title = `CyShield Investigation Report — ${scan.scanId} (${scan.verdict.toUpperCase()})`;

  // Step 1: Create the presentation
  const createRes = await fetch('https://slides.googleapis.com/v1/presentations', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ title }),
  });

  if (!createRes.ok) {
    const errText = await createRes.text();
    throw new Error(`Google Slides API error (${createRes.status}): ${errText}`);
  }

  const created = await createRes.json();
  const presentationId: string = created.presentationId;

  // Step 2: Add structured investigation slides via batchUpdate
  const slide2Id = `cyshield_slide_signals_${Date.now()}`;
  const slide2TitleId = `cyshield_s2_title_${Date.now()}`;
  const slide2BodyId = `cyshield_s2_body_${Date.now()}`;

  const slide3Id = `cyshield_slide_governance_${Date.now()}`;
  const slide3TitleId = `cyshield_s3_title_${Date.now()}`;
  const slide3BodyId = `cyshield_s3_body_${Date.now()}`;

  const signalSummaryLines =
    scan.signals.length > 0
      ? scan.signals
          .slice(0, 5)
          .map((s, i) => `${i + 1}. [${s.ruleName}] (${s.severity.toUpperCase()}): ${s.matchedSnippet}`)
          .join('\n')
      : 'No heuristic rules triggered. Payload passed all 10 pattern checks.';

  const hiddenLayerNote = scan.webpageAnalysis
    ? `\nWebpage Layer Split: Visible Risk ${scan.webpageAnalysis.visibleRiskScore} (${scan.webpageAnalysis.visibleVerdict}) | Hidden HTML Risk ${scan.webpageAnalysis.hiddenRiskScore} (${scan.webpageAnalysis.hiddenVerdict})`
    : '';

  const judgeNote = scan.judgeAssessment
    ? `Gemini AI Judge (${scan.judgeAssessment.boundaryTagUsed}):\nVerdict: ${scan.judgeAssessment.verdict.toUpperCase()} (Confidence: ${scan.judgeAssessment.confidence})\nReasoning: ${scan.judgeAssessment.reasoning}`
    : 'Optional LLM Judge: Disabled (Local-first Llama Prompt Guard 2 + Heuristics only).';

  const requests: any[] = [
    // Create Slide 2: Verdict & Signal Breakdown
    {
      createSlide: {
        objectId: slide2Id,
        insertionIndex: 1,
        slideLayoutReference: {
          predefinedLayout: 'TITLE_AND_BODY',
        },
        placeholderIdMappings: [
          {
            layoutPlaceholder: { type: 'TITLE', index: 0 },
            objectId: slide2TitleId,
          },
          {
            layoutPlaceholder: { type: 'BODY', index: 0 },
            objectId: slide2BodyId,
          },
        ],
      },
    },
    {
      insertText: {
        objectId: slide2TitleId,
        text: `01 — Verdict: ${scan.verdict.toUpperCase().replace('_', ' ')} (Risk ${scan.riskScore})`,
      },
    },
    {
      insertText: {
        objectId: slide2BodyId,
        text: `Scan ID: ${scan.scanId} · Source: ${scan.sourceLabel} (${scan.sourceType})\nPayload Hash: ${scan.payloadHash}\nDevice Node: ${scan.deviceFingerprint}\nAction: ${scan.action}${hiddenLayerNote}\n\nDetected Signals (${scan.totalSignalsCount}):\n${signalSummaryLines}`,
      },
    },
    // Create Slide 3: Judge Verification & Human-in-the-Loop Governance
    {
      createSlide: {
        objectId: slide3Id,
        insertionIndex: 2,
        slideLayoutReference: {
          predefinedLayout: 'TITLE_AND_BODY',
        },
        placeholderIdMappings: [
          {
            layoutPlaceholder: { type: 'TITLE', index: 0 },
            objectId: slide3TitleId,
          },
          {
            layoutPlaceholder: { type: 'BODY', index: 0 },
            objectId: slide3BodyId,
          },
        ],
      },
    },
    {
      insertText: {
        objectId: slide3TitleId,
        text: '02 — AI Judge Verification & Analyst Governance',
      },
    },
    {
      insertText: {
        objectId: slide3BodyId,
        text: `${judgeNote}\n\nCyShield Policy:\n0 signals -> clean. 1 -> suspicious. 2 or more -> injection likely.\nNothing is auto-blocked: a human security analyst makes the final call.`,
      },
    },
  ];

  // Also populate Slide 1 title if default slide exists
  const firstSlide = created.slides?.[0];
  const firstTitleEl = firstSlide?.pageElements?.find(
    (el: any) =>
      el.shape?.placeholder?.type === 'CENTERED_TITLE' || el.shape?.placeholder?.type === 'TITLE'
  );
  const firstSubtitleEl = firstSlide?.pageElements?.find(
    (el: any) => el.shape?.placeholder?.type === 'SUBTITLE'
  );

  if (firstTitleEl?.objectId) {
    requests.unshift({
      insertText: {
        objectId: firstTitleEl.objectId,
        text: 'CyShield Security Investigation Report',
      },
    });
  }
  if (firstSubtitleEl?.objectId) {
    requests.unshift({
      insertText: {
        objectId: firstSubtitleEl.objectId,
        text: `Scan ${scan.scanId} · Verdict: ${scan.verdict.toUpperCase()} · Risk Score: ${scan.riskScore} · Generated ${new Date(scan.timestamp).toLocaleString()}`,
      },
    });
  }

  await fetch(`https://slides.googleapis.com/v1/presentations/${presentationId}:batchUpdate`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ requests }),
  });

  return {
    presentationId,
    title,
    url: `https://docs.google.com/presentation/d/${presentationId}/edit`,
  };
}
