import {
  AI_DISCLAIMER,
  AiGroundingError,
  AiNotConfiguredError,
  checkGrounding,
} from '@surface/shared';
import type { AiExplanationProvider, ExplanationRequest, ExplanationResponse } from '@surface/shared';
import type { AppConfig } from '../config/env.js';

interface GeminiResponse {
  candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
}

const GEMINI_ENDPOINT = 'https://generativelanguage.googleapis.com/v1beta/models';

/**
 * Gemini-backed explanation provider. It is a thin transport over the public
 * REST API. The provider is disabled when GEMINI_API_KEY is empty.
 *
 * Grounding rule: the model must answer in JSON with `text` and `citedEvidenceIds`.
 * Any citation that is not in the supplied evidence list makes the answer
 * ungrounded, and the caller must surface that to the user.
 */
export class GeminiExplanationProvider implements AiExplanationProvider {
  readonly provider = 'gemini';
  readonly model: string;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;

  constructor(config: Pick<AppConfig, 'GEMINI_API_KEY' | 'GEMINI_MODEL'>, fetchImpl: typeof fetch = fetch) {
    this.apiKey = config.GEMINI_API_KEY;
    this.model = config.GEMINI_MODEL;
    this.fetchImpl = fetchImpl;
  }

  isConfigured(): boolean {
    return this.apiKey.trim().length > 0;
  }

  async explain(request: ExplanationRequest): Promise<ExplanationResponse> {
    if (!this.isConfigured()) throw new AiNotConfiguredError(this.provider);

    const evidenceBlock = request.evidence
      .map((e) => `- id=${e.id} | ${e.title} | ${e.summary}`)
      .join('\n');

    const prompt = [
      'You explain security findings using ONLY the evidence supplied below.',
      'Do not invent facts, do not add external knowledge, and do not change severity or verification status.',
      'If the evidence is not enough to answer, say so.',
      'Return strict JSON: {"text": string, "citedEvidenceIds": string[]}.',
      '',
      `Finding: ${request.title}`,
      `Severity: ${request.severity}`,
      `Verification: ${request.verification}`,
      `Risk explanation: ${request.riskExplanation}`,
      request.question ? `Analyst question: ${request.question}` : '',
      '',
      'Evidence:',
      evidenceBlock,
    ].join('\n');

    const url = `${GEMINI_ENDPOINT}/${encodeURIComponent(this.model)}:generateContent`;
    const response = await this.fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': this.apiKey,
      },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.1, responseMimeType: 'application/json' },
      }),
    });

    if (!response.ok) {
      throw new Error(`Gemini API request failed with status ${response.status}.`);
    }

    const payload = (await response.json()) as GeminiResponse;
    const raw = payload.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('') ?? '';
    let parsed: { text?: unknown; citedEvidenceIds?: unknown };
    try {
      parsed = JSON.parse(raw) as { text?: unknown; citedEvidenceIds?: unknown };
    } catch {
      throw new AiGroundingError('The model did not return valid JSON. The explanation was discarded.');
    }
    const text = typeof parsed.text === 'string' ? parsed.text.trim() : '';
    const cited = Array.isArray(parsed.citedEvidenceIds) ? parsed.citedEvidenceIds.filter((x): x is string => typeof x === 'string') : [];
    if (!text) throw new AiGroundingError('The model returned an empty explanation.');
    const grounding = checkGrounding(cited, request.evidence);

    return {
      findingId: request.findingId,
      text,
      citedEvidenceIds: grounding.citedEvidenceIds,
      grounded: grounding.grounded,
      model: this.model,
      provider: this.provider,
      generatedAt: new Date().toISOString(),
      disclaimer: AI_DISCLAIMER,
    };
  }
}
