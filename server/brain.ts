import { GoogleGenAI, Type } from '@google/genai';
import crypto from 'node:crypto';
import type {
  AIProviderId,
  AssessmentRecord,
  BrainActionProposal,
  BrainMessage,
  EvidenceItem,
  ProviderStatus,
  TargetScope,
} from '../src/types/fx1.ts';
import { loadState } from './store.ts';
import { filterEvidenceForBrainCloud } from './evidencePrivacy.ts';
import { filterAccessibleEvidence } from './cameraAuthorization.ts';

function getGeminiClient(): GoogleGenAI | null {
  const key = process.env.GEMINI_API_KEY?.trim();
  if (!key || key === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey: key,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export async function probeOllama(baseUrl: string): Promise<{ reachable: boolean; models: string[] }> {
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { reachable: false, models: [] };
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1800);
    try {
      const res = await fetch(`${parsed.origin}/api/tags`, { signal: controller.signal });
      if (!res.ok) return { reachable: false, models: [] };
      const data = (await res.json()) as { models?: Array<{ name: string }> };
      return {
        reachable: true,
        models: (data.models || []).map((m) => m.name),
      };
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return { reachable: false, models: [] };
  }
}

const lastSuccess=new Map<string,number>();
function observed(id:string){return (lastSuccess.get(id)??0)>Date.now()-300000}
export async function getProviderStatuses(internetConnected: boolean): Promise<ProviderStatus[]> {
  const state = loadState();
  const geminiConfigured = Boolean(process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');
  const openaiConfigured = Boolean(process.env.OPENAI_API_KEY?.trim());
  const anthropicConfigured = Boolean(process.env.ANTHROPIC_API_KEY?.trim());
  const cerebrasConfigured = Boolean(process.env.CEREBRAS_API_KEY?.trim());

  const ollamaProbe = await probeOllama(state.settings.ollamaBaseUrl);

  return [
    {
      id: 'gemini',
      name: 'Google Gemini',
      kind: 'cloud',
      configured: geminiConfigured,
      reachable: internetConnected && geminiConfigured && observed('gemini'),
      activeModel: 'gemini-4-hydrogen',
      note: !internetConnected
        ? 'Cloud offline — standby'
        : geminiConfigured
          ? 'Credential configured; connectivity requires a successful request'
          : 'GEMINI_API_KEY not configured',
    },
    {
      id: 'openai',
      name: 'OpenAI',
      kind: 'cloud',
      configured: openaiConfigured,
      reachable: internetConnected && openaiConfigured && observed('openai'),
      activeModel: 'gpt-4o-mini',
      note: !internetConnected
        ? 'Cloud offline — standby'
        : openaiConfigured
          ? 'Credential configured; connectivity requires a successful request'
          : 'OPENAI_API_KEY not set',
    },
    {
      id: 'anthropic',
      name: 'Anthropic',
      kind: 'cloud',
      configured: anthropicConfigured,
      reachable: internetConnected && anthropicConfigured && observed('anthropic'),
      activeModel: 'claude-3-5-sonnet-latest',
      note: !internetConnected
        ? 'Cloud offline — standby'
        : anthropicConfigured
          ? 'Credential configured; connectivity requires a successful request'
          : 'ANTHROPIC_API_KEY not set',
    },
    {
      id: 'cerebras',
      name: 'Cerebras',
      kind: 'cloud',
      configured: cerebrasConfigured,
      reachable: internetConnected && cerebrasConfigured && observed('cerebras'),
      activeModel: 'llama-3.3-70b',
      note: !internetConnected
        ? 'Cloud offline — standby'
        : cerebrasConfigured
          ? 'Credential configured; connectivity requires a successful request'
          : 'CEREBRAS_API_KEY not set',
    },
    {
      id: 'ollama',
      name: 'Ollama (Local LLM)',
      kind: 'local',
      configured: Boolean(state.settings.ollamaBaseUrl),
      reachable: ollamaProbe.reachable,
      activeModel: ollamaProbe.models[0] || state.settings.ollamaModel,
      note: ollamaProbe.reachable
        ? `Connected locally (${ollamaProbe.models.length} model(s) installed)`
        : `No local daemon responding at ${state.settings.ollamaBaseUrl}`,
    },
    {
      id: 'deterministic',
      name: 'FX1 Deterministic Engine',
      kind: 'deterministic',
      configured: true,
      reachable: true,
      activeModel: 'fx1-rule-correlator-v1',
      note: 'Always available offline for local correlation and safety checks',
    },
  ];
}

function buildContextSummary(
  scopes: TargetScope[],
  assessments: AssessmentRecord[],
  evidence: EvidenceItem[]
): {
  promptContext: string;
  inconsistencies: string[];
} {
  const inconsistencies: string[] = [];

  const unverifiedEvidence = evidence.filter((e) => e.validationStatus === 'unverified');
  if (unverifiedEvidence.length > 0) {
    inconsistencies.push(
      `${unverifiedEvidence.length} evidence item(s) remain unverified and must not be treated as confirmed vulnerabilities.`
    );
  }

  const unverifiedImports = assessments.filter(
    (a) => a.source === 'imported' && a.findings.some((f) => f.validationStatus === 'unverified')
  );
  if (unverifiedImports.length > 0) {
    inconsistencies.push(
      `${unverifiedImports.length} imported scan assessment(s) contain unverified findings awaiting manual validation.`
    );
  }

  const expiredScopes = scopes.filter((s) => Date.parse(s.validUntil) < Date.now());
  if (expiredScopes.length > 0) {
    inconsistencies.push(`${expiredScopes.length} target scope(s) have expired authorization windows.`);
  }

  const verifiedFindingsCount = assessments.reduce(
    (acc, a) => acc + a.findings.filter((f) => f.validationStatus === 'verified').length,
    0
  );

  const lines: string[] = [
    `Approved Target Scopes (${scopes.filter((s) => s.approved).length} approved / ${scopes.length} total):`,
    ...scopes.slice(-8).map(
      (s) =>
        `- [${s.id}] ${s.name}: target=${s.target}, approved=${s.approved}, modules=[${s.allowedModules.join(', ')}], validUntil=${s.validUntil}`
    ),
    `\nRecent Assessments (${assessments.length} total, ${verifiedFindingsCount} verified findings):`,
    ...assessments.slice(-8).map(
      (a) =>
        `- [${a.moduleId}] ${a.target} (${a.source}, ${a.completedAt}): ${a.summary} Findings: ${a.findings
          .slice(0, 5)
          .map((f) => `[${f.severity.toUpperCase()}/${f.validationStatus}] ${f.title}`)
          .join('; ')}`
    ),
    `\nCollected Evidence (${evidence.length} total):`,
    ...evidence.slice(-8).map(
      (e) =>
        `- [${e.kind}/${e.validationStatus}] ${e.title} (sha256:${e.sha256.slice(0, 12)}): ${e.localSummary}${e.aiAnalysis ? ` | Analysis: ${e.aiAnalysis.slice(0, 220)}` : ''}`
    ),
  ];

  return {
    promptContext: lines.join('\n'),
    inconsistencies,
  };
}

function runDeterministicBrain(
  query: string,
  scopes: TargetScope[],
  assessments: AssessmentRecord[],
  evidence: EvidenceItem[],
  baseInconsistencies: string[],
  offlineNotice: string
): Omit<BrainMessage, 'id' | 'role' | 'createdAt'> {
  const q = query.toLowerCase();
  const approvedScopes = scopes.filter((s) => s.approved && Date.parse(s.validUntil) >= Date.now());
  const allFindings = assessments.flatMap((a) =>
    a.findings.map((f) => ({ ...f, target: a.target, moduleId: a.moduleId }))
  );
  const highOrMed = allFindings.filter((f) => f.severity === 'high' || f.severity === 'medium' || f.severity === 'critical');
  const unverified = allFindings.filter((f) => f.validationStatus === 'unverified');

  const lines: string[] = [];
  lines.push(`${offlineNotice}`);
  lines.push(
    `Local deterministic state summary: ${approvedScopes.length} active approved scope(s), ${assessments.length} assessment(s), ${evidence.length} evidence item(s).`
  );

  if (highOrMed.length > 0) {
    lines.push(
      `Priority findings (${highOrMed.length}): ` +
        highOrMed
          .slice(0, 5)
          .map((f) => `${f.title} on ${f.target} [${f.severity}/${f.validationStatus}]`)
          .join('; ')
    );
  } else {
    lines.push('No critical, high, or medium findings are currently recorded in local storage.');
  }

  if (unverified.length > 0) {
    lines.push(
      `${unverified.length} finding(s) are marked unverified (e.g., imported Nmap or visual evidence) and require analyst confirmation before inclusion as verified issues.`
    );
  }

  const nextSteps: string[] = [];
  const proposals: BrainActionProposal[] = [];

  if (approvedScopes.length === 0) {
    nextSteps.push('Create and approve an explicit Target Scope with written authorization reference before running assessments.');
  } else {
    const primaryScope = approvedScopes[0];
    const ranModules = new Set(
      assessments.filter((a) => a.scopeId === primaryScope.id).map((a) => a.moduleId)
    );
    for (const mod of primaryScope.allowedModules) {
      if (!ranModules.has(mod) && mod !== 'nmap_import') {
        nextSteps.push(`Run ${mod} on authorized target ${primaryScope.target}.`);
        proposals.push({
          id: crypto.randomUUID(),
          label: `Run ${mod} on ${primaryScope.target}`,
          moduleId: mod,
          target: primaryScope.target,
          scopeId: primaryScope.id,
          rationale: `Module ${mod} is permitted under "${primaryScope.name}" and has no recent local assessment.`,
          requiresApproval: true,
        });
      }
    }
    if (q.includes('header') || q.includes('web') || q.includes('http')) {
      if (primaryScope.allowedModules.includes('http_headers')) {
        proposals.push({
          id: crypto.randomUUID(),
          label: `Audit HTTP headers for ${primaryScope.target}`,
          moduleId: 'http_headers',
          target: primaryScope.target,
          scopeId: primaryScope.id,
          rationale: 'Inspect HSTS, CSP, X-Frame-Options, and server disclosure headers safely.',
          requiresApproval: true,
        });
      }
    }
  }

  if (evidence.length > 0) {
    nextSteps.push('Review unverified visual/Nmap evidence items in the Scanners & Evidence tab to confirm or dismiss.');
  }

  return {
    content: lines.join('\n\n'),
    providerUsed: 'deterministic',
    modelUsed: 'fx1-rule-correlator-v1',
    offlineFallback: true,
    inconsistencies: baseInconsistencies,
    nextSteps,
    proposals: proposals.slice(0, 3),
  };
}

export async function queryBrain(params: {
  prompt: string;
  preferredProvider?: AIProviderId;
  internetConnected: boolean;
  contextEvidenceIds?: string[];
  operatorId: string;
}): Promise<Omit<BrainMessage, 'id' | 'role' | 'createdAt'>> {
  const state = loadState();
  const visibleEvidence = filterAccessibleEvidence(params.operatorId, state.evidence);
  const selectedEvidence =
    params.contextEvidenceIds && params.contextEvidenceIds.length > 0
      ? visibleEvidence.filter((e) => params.contextEvidenceIds!.includes(e.id))
      : visibleEvidence;

  const cloudEligibleEvidence = filterEvidenceForBrainCloud(selectedEvidence);
  const { promptContext, inconsistencies } = buildContextSummary(
    state.scopes,
    state.assessments,
    cloudEligibleEvidence
  );

  const systemInstruction = [
    'You are THE BRAIN of FX1 White Hacker, an authorized defensive cybersecurity command centre.',
    'Rules:',
    '1. Never execute or generate arbitrary shell commands or exploit payloads.',
    '2. Treat imported findings and visual artifacts marked "unverified" strictly as unverified evidence requiring validation.',
    '3. Detect inconsistencies, missing assessments, and expired authorization scopes.',
    '4. Only recommend safe, authorized next steps matching approved Target Scopes.',
    '5. Respond clearly and concisely in structured JSON.',
  ].join('\n');

  const fullUserPrompt = `Operator Question:\n${params.prompt}\n\nLocal FX1 Context:\n${promptContext}`;

  const statuses = await getProviderStatuses(params.internetConnected);
  const preferred = params.preferredProvider || 'gemini';

  // Choose active provider honestly based on connectivity & availability
  let chosen: ProviderStatus | undefined = statuses.find((s) => s.id === preferred && (s.reachable || (s.kind==='cloud' && s.configured && params.internetConnected)));
  if (!chosen) {
    if (!params.internetConnected) {
      // Offline: try local Ollama first, else deterministic
      chosen =
        statuses.find((s) => s.id === 'ollama' && s.reachable) ||
        statuses.find((s) => s.id === 'deterministic');
    } else {
      chosen =
        statuses.find((s) => s.id === 'gemini' && s.configured) ||
        statuses.find((s) => s.id === 'ollama' && s.reachable) ||
        statuses.find((s) => s.id === 'openai' && s.configured) ||
        statuses.find((s) => s.id === 'anthropic' && s.configured) ||
        statuses.find((s) => s.id === 'cerebras' && s.configured) ||
        statuses.find((s) => s.id === 'deterministic');
    }
  }

  if (!chosen || chosen.id === 'deterministic') {
    const reason = !params.internetConnected
      ? 'Offline Mode Active: Cloud AI providers are unreachable and no local Ollama LLM daemon was detected. Running FX1 Deterministic Local Engine.'
      : 'No cloud or local LLM provider is currently configured/reachable. Running FX1 Deterministic Local Engine.';
    return runDeterministicBrain(
      params.prompt,
      state.scopes,
      state.assessments,
      selectedEvidence,
      inconsistencies,
      reason
    );
  }

  try {
    if (chosen.id === 'gemini') {
      const ai = getGeminiClient();
      if (!ai) throw new Error('Gemini client unavailable');
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: fullUserPrompt,
        config: {
          systemInstruction,
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              answer: { type: Type.STRING },
              inconsistencies: { type: Type.ARRAY, items: { type: Type.STRING } },
              nextSteps: { type: Type.ARRAY, items: { type: Type.STRING } },
              recommendedModule: { type: Type.STRING },
              recommendedTarget: { type: Type.STRING },
            },
          },
        },
      });

      const parsed = JSON.parse((response.text ?? '{}').trim()) as {
        answer?: string;
        inconsistencies?: string[];
        nextSteps?: string[];
        recommendedModule?: string;
        recommendedTarget?: string;
      };

      const proposals: BrainActionProposal[] = [];
      const validMods = new Set(['dns_intel', 'http_headers', 'email_sec', 'ip_intel']);
      if (parsed.recommendedModule && validMods.has(parsed.recommendedModule) && parsed.recommendedTarget) {
        const matchedScope = state.scopes.find(
          (s) => s.approved && s.target.toLowerCase() === parsed.recommendedTarget!.toLowerCase()
        );
        if (matchedScope) {
          proposals.push({
            id: crypto.randomUUID(),
            label: `Run ${parsed.recommendedModule} on ${matchedScope.target}`,
            moduleId: parsed.recommendedModule as BrainActionProposal['moduleId'],
            target: matchedScope.target,
            scopeId: matchedScope.id,
            rationale: 'Recommended by FX1 Brain based on approved scope and evidence gaps.',
            requiresApproval: true,
          });
        }
      }

      lastSuccess.set(chosen.id,Date.now());
      return {
        content: parsed.answer || response.text || 'Analysis complete.',
        providerUsed: 'gemini',
        modelUsed: 'gemini-4-hydrogen',
        offlineFallback: false,
        inconsistencies: [...new Set([...inconsistencies, ...(parsed.inconsistencies || [])])],
        nextSteps: parsed.nextSteps || [],
        proposals,
      };
    }

    if (chosen.id === 'ollama') {
      const parsedUrl = new URL(state.settings.ollamaBaseUrl);
      const res = await fetch(`${parsedUrl.origin}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: chosen.activeModel,
          stream: false,
          messages: [
            { role: 'system', content: systemInstruction },
            { role: 'user', content: fullUserPrompt },
          ],
        }),
      });
      if (!res.ok) throw new Error(`Ollama returned ${res.status}`);
      const data = (await res.json()) as { message?: { content?: string } };
      return {
        content: data.message?.content || 'Local model returned empty response.',
        providerUsed: 'ollama',
        modelUsed: chosen.activeModel,
        offlineFallback: !params.internetConnected,
        inconsistencies,
        nextSteps: [],
        proposals: [],
      };
    }

    if (chosen.id === 'openai' || chosen.id === 'cerebras') {
      const endpoint =
        chosen.id === 'openai'
          ? 'https://api.openai.com/v1/chat/completions'
          : 'https://api.cerebras.ai/v1/chat/completions';
      const apiKey =
        chosen.id === 'openai' ? process.env.OPENAI_API_KEY : process.env.CEREBRAS_API_KEY;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model: chosen.activeModel,
          messages: [
            { role: 'system', content: systemInstruction },
            { role: 'user', content: fullUserPrompt },
          ],
        }),
      });
      if (!res.ok) throw new Error(`${chosen.name} returned HTTP ${res.status}`);
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      lastSuccess.set(chosen.id,Date.now());
      return {
        content: data.choices?.[0]?.message?.content || 'Empty response.',
        providerUsed: chosen.id,
        modelUsed: chosen.activeModel,
        offlineFallback: false,
        inconsistencies,
        nextSteps: [],
        proposals: [],
      };
    }

    if (chosen.id === 'anthropic') {
      const res = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': process.env.ANTHROPIC_API_KEY || '',
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: chosen.activeModel,
          max_tokens: 1024,
          system: systemInstruction,
          messages: [{ role: 'user', content: fullUserPrompt }],
        }),
      });
      if (!res.ok) throw new Error(`Anthropic returned HTTP ${res.status}`);
      const data = (await res.json()) as { content?: Array<{ text?: string }> };
      lastSuccess.set(chosen.id,Date.now());
      return {
        content: data.content?.[0]?.text || 'Empty response.',
        providerUsed: 'anthropic',
        modelUsed: chosen.activeModel,
        offlineFallback: false,
        inconsistencies,
        nextSteps: [],
        proposals: [],
      };
    }
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Provider call failed';
    return runDeterministicBrain(
      params.prompt,
      state.scopes,
      state.assessments,
      selectedEvidence,
      inconsistencies,
      `Provider "${chosen.name}" failed (${errMsg}). Switched cleanly to FX1 Deterministic Local Engine:`
    );
  }

  return runDeterministicBrain(
    params.prompt,
    state.scopes,
    state.assessments,
    selectedEvidence,
    inconsistencies,
    'FX1 Deterministic Local Engine:'
  );
}
