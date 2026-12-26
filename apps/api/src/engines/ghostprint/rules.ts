import type { Severity } from '@surface/shared';
import type { GhostprintObservation, GhostprintObservationStatus } from './parser.js';

export const GHOSTPRINT_RULES_VERSION = 'ghostprint-rules-0.1';
export const GHOSTPRINT_ENGINE_VERSION = '0.1.0';

export interface GhostprintRuleDefinition {
  id: string;
  code: string;
  name: string;
  description: string;
  requiredEvidence: string;
  conditions: string;
  severity: Severity;
  severityNote: string;
  confidenceCalculation: string;
  remediation: string;
  limitations: string[];
}

/**
 * Documented, versioned deterministic GHOSTPRINT ruleset. Every rule requires
 * an explicit observation that supports its conclusion. Missing records are
 * never treated as findings unless the observation records a verified absence.
 */
export const GHOSTPRINT_RULES: GhostprintRuleDefinition[] = [
  {
    id: 'GP-001-public-contact',
    code: 'GP-001',
    name: 'Public organizational contact exposure',
    description: 'A role, generic or department organizational contact is publicly exposed on an organizational domain.',
    requiredEvidence: 'public_contact observation with contact_type and exposed_field; masked contact value when supplied.',
    conditions: 'record_type=public_contact. severity is medium for personal contacts and low for role, generic or department contacts.',
    severity: 'low',
    severityNote: 'Low for role, generic or department contacts; medium for personal contacts.',
    confidenceCalculation: 'Observation confidence when supplied (0..1); otherwise 0.6. A public contact record is an inferred exposure, not proof of misuse.',
    remediation: 'Replace personal or role contact details on public pages with a monitored contact form, reduce published metadata, and confirm the business need for each public contact.',
    limitations: [
      'A public organizational contact is not automatically a security incident or evidence of compromise.',
      'Only the supplied record is evaluated; unlisted public pages are not checked.',
    ],
  },
  {
    id: 'GP-002-internal-hostname-disclosure',
    code: 'GP-002',
    name: 'Internal hostname or infrastructure metadata disclosure',
    description: 'An internal hostname, technology or infrastructure metadata reference appears in a public or non-public-supplied record.',
    requiredEvidence: 'internal_system_reference observation, or internal_metadata observation with indicator hostname/technology/other and classification internal or confidential.',
    conditions: 'record_type=internal_system_reference, or record_type=internal_metadata with classification internal/confidential and indicator in hostname, technology, other.',
    severity: 'medium',
    severityNote: 'Medium for internal hostname, technology or infrastructure metadata disclosure.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.7. Findings are inferred from the supplied record.',
    remediation: 'Remove internal hostnames and infrastructure metadata from public records, documents and error responses. Review where the disclosure originated.',
    limitations: [
      'A disclosed internal hostname does not show that the host is reachable or vulnerable.',
      'Unknown or public classifications do not trigger this rule.',
    ],
  },
  {
    id: 'GP-003-document-metadata',
    code: 'GP-003',
    name: 'Sensitive document metadata disclosure',
    description: 'Supplied document metadata reveals organizational information such as authoring paths, software, internal hostnames or other internal fields.',
    requiredEvidence: 'document_metadata observation with contains_internal_info=true and the metadata fields that were observed.',
    conditions: 'record_type=document_metadata and contains_internal_info=true. Internal documents with classification internal/confidential are reported separately by GP-011.',
    severity: 'medium',
    severityNote: 'Medium for internal document metadata in public documents.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.75.',
    remediation: 'Strip metadata from published documents (author, software, paths, hostnames), apply a publication checklist, and republish sanitized copies.',
    limitations: [
      'A public document is not automatically sensitive. The rule fires only when the supplied observation states that internal metadata is present.',
      'Document content is not downloaded or inspected by SURFACE.',
    ],
  },
  {
    id: 'GP-004-organizational-information-disclosure',
    code: 'GP-004',
    name: 'Organizational information disclosure in public records',
    description: 'A public document or authorized assessment disclosure record contains organizational information that should not be public.',
    requiredEvidence: 'information_disclosure observation, or public_document observation with contains_organizational_info=true and classification public/unknown.',
    conditions: 'record_type=information_disclosure, or record_type=public_document with contains_organizational_info=true and classification not internal/confidential.',
    severity: 'medium',
    severityNote: 'Medium; high for information_disclosure records that explicitly disclose infrastructure or organizational details.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.65 (public document) or 0.75 (assessment disclosure).',
    remediation: 'Review the disclosed organizational information with the content owner, remove or minimize it, and confirm which publication artifacts need correction.',
    limitations: [
      'The finding records an exposure described by the authorized observation, not proven unauthorized access.',
      'No exploitation, credential use or breach conclusion is drawn.',
    ],
  },
  {
    id: 'GP-005-spf-weakness',
    code: 'GP-005',
    name: 'SPF configuration weakness supported by evidence',
    description: 'The supplied DNS observation records a verified absence of SPF or a permissive SPF policy.',
    requiredEvidence: 'dns_observation with record=spf and presence=absent_verified, or presence=present with permissive=true or an all mechanism of pass/neutral.',
    conditions: 'record_type=dns_observation, record=spf. presence=not_collected produces a coverage gap and no finding.',
    severity: 'medium',
    severityNote: 'Medium for verified absence or a permissive SPF policy.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.8 for verified absence and 0.7 for a permissive policy.',
    remediation: 'Publish an SPF record that lists only authorized senders and ends with a restrictive all mechanism; validate with the mail owner before rollout.',
    limitations: [
      'A DNS observation is not proof of successful spoofing or mail delivery.',
      'An omitted record is not treated as missing unless the observation states a verified absence.',
    ],
  },
  {
    id: 'GP-006-dmarc-weakness',
    code: 'GP-006',
    name: 'DMARC configuration weakness supported by evidence',
    description: 'The supplied DNS observation records a verified absence of DMARC or a policy of none.',
    requiredEvidence: 'dns_observation with record=dmarc and presence=absent_verified, or presence=present with policy=none.',
    conditions: 'record_type=dns_observation, record=dmarc. presence=not_collected produces a coverage gap and no finding.',
    severity: 'medium',
    severityNote: 'Medium for verified absence or p=none. Potentially permissive policy, not proof of spoofing.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.8 for verified absence and 0.7 for p=none.',
    remediation: 'Publish a DMARC record, move gradually to p=quarantine then p=reject, and monitor aggregate reports with the mail owner.',
    limitations: [
      'A p=none or missing DMARC policy does not prove that spoofing occurred or succeeded.',
      'SPF alignment and report destinations are evaluated only when present in the observation metadata.',
    ],
  },
  {
    id: 'GP-007-dkim-gap-or-weakness',
    code: 'GP-007',
    name: 'DKIM configuration evidence gap or weakness',
    description: 'The supplied DNS observation records a verified absence of DKIM or a weak DKIM key size.',
    requiredEvidence: 'dns_observation with record=dkim and presence=absent_verified, or presence=present with key_bits < 1024.',
    conditions: 'record_type=dns_observation, record=dkim. A missing observation (presence=not_collected) is a coverage gap, never a weakness.',
    severity: 'low',
    severityNote: 'Low for verified absence; medium for a weak key size below 1024 bits.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.8 for verified absence and 0.7 for a weak key.',
    remediation: 'Configure DKIM signing for authorized mail streams with at least 1024-bit (preferably 2048-bit) keys and rotate selectors on a schedule.',
    limitations: [
      'Missing DKIM evidence is unknown, not proof that DKIM is absent.',
      'Key rotation status and selector history are not evaluated.',
    ],
  },
  {
    id: 'GP-008-unexpected-public-service',
    code: 'GP-008',
    name: 'Unexpected public organizational service reference',
    description: 'An authorized record references a public organizational service or endpoint that is not expected to be public.',
    requiredEvidence: 'digital_footprint observation with exposure=public and expected_public=false.',
    conditions: 'record_type=digital_footprint and exposure=public and expected_public=false. Expected public services and internal-only observations do not trigger this rule.',
    severity: 'medium',
    severityNote: 'Medium for an unexpected public service reference.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.65.',
    remediation: 'Confirm with the service owner whether the public endpoint is intended. Restrict exposure or document the business requirement.',
    limitations: [
      'The rule reports what the supplied authorized records reference; it does not scan, probe or enumerate the service.',
      'unexpected public does not mean the service is vulnerable or exploited.',
    ],
  },
  {
    id: 'GP-009-duplicate-inconsistent-domain-identity',
    code: 'GP-009',
    name: 'Duplicate or inconsistent domain identity record',
    description: 'The supplied identity records contain duplicate or inconsistent domain or organization identity values.',
    requiredEvidence: 'domain_identity observation with canonical and observed values and issue duplicate or inconsistent.',
    conditions: 'record_type=domain_identity.',
    severity: 'low',
    severityNote: 'Low for domain identity inconsistencies; no compromise is inferred.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.7.',
    remediation: 'Choose one canonical domain identity, update public records and certificates to match it, and redirect or retire duplicates.',
    limitations: [
      'Duplicate or inconsistent identity records do not by themselves indicate phishing or domain takeover.',
      'Ownership of each domain is not verified by SURFACE.',
    ],
  },
  {
    id: 'GP-010-obsolete-public-record',
    code: 'GP-010',
    name: 'Potentially obsolete public organizational record',
    description: 'A public record is older than one year relative to the reference date and is still described as public.',
    requiredEvidence: 'obsolete_record observation with still_public=true and last_verified_at older than 365 days before the reference date.',
    conditions: 'record_type=obsolete_record, still_public=true, and referenceDate - last_verified_at > 365 days.',
    severity: 'low',
    severityNote: 'Low; outdated public information may mislead users or reveal retired infrastructure.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.6.',
    remediation: 'Confirm whether the public record is still accurate. Remove or update retired public information and record the verification date.',
    limitations: [
      'Age is computed from supplied dates only; the record may still be accurate.',
      'This rule does not check live public sources.',
    ],
  },
  {
    id: 'GP-011-sensitive-public-document',
    code: 'GP-011',
    name: 'Sensitive public document exposure',
    description: 'A document described as internal or confidential in the supplied observation is observed in a public location.',
    requiredEvidence: 'public_document observation with classification internal or confidential.',
    conditions: 'record_type=public_document and classification in internal, confidential.',
    severity: 'high',
    severityNote: 'High for an internal or confidential document observed publicly, as declared by the authorized observation.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.75.',
    remediation: 'Remove the public copy, confirm whether the document contains sensitive operational information, and review how it was published.',
    limitations: [
      'Classification comes from the authorized observation; SURFACE does not inspect document contents.',
      'A public document is not automatically sensitive.',
    ],
  },
  {
    id: 'GP-012-internal-identifier-disclosure',
    code: 'GP-012',
    name: 'Internal email or organizational identifier disclosure',
    description: 'An internal email address or organizational identifier is disclosed in metadata supplied by an authorized observation.',
    requiredEvidence: 'internal_metadata observation with classification internal or confidential and indicator internal_email or organizational_identifier.',
    conditions: 'record_type=internal_metadata with classification internal/confidential and indicator in internal_email, organizational_identifier.',
    severity: 'medium',
    severityNote: 'Medium for internal identifier disclosure; values are masked in stored records.',
    confidenceCalculation: 'Observation confidence when supplied; otherwise 0.65.',
    remediation: 'Remove internal identifiers from public metadata and documents, and replace them with public contact points where needed.',
    limitations: [
      'The disclosed identifier does not establish account access, authentication or compromise.',
      'Contact values are masked; the original unmasked value is not stored.',
    ],
  },
];

export const GHOSTPRINT_RULE_BY_CODE = new Map(GHOSTPRINT_RULES.map((rule) => [rule.code, rule]));

export interface GhostprintRuleMatch {
  rule: GhostprintRuleDefinition;
  observation: GhostprintObservation;
  findingCategory: 'identity_exposure' | 'misconfiguration';
  severity: Severity;
  confidence: number;
  observationStatus: GhostprintObservationStatus;
  title: string;
  description: string;
  facts: Record<string, unknown>;
  remediation: string;
}

export interface GhostprintEvaluation {
  matches: GhostprintRuleMatch[];
  gaps: string[];
  overflow: number;
  stats: Record<string, number>;
}

const MISCONFIGURATION_RULES = new Set(['GP-005', 'GP-006', 'GP-007', 'GP-009']);

function roundConfidence(value: number): number {
  return Math.round(Math.min(1, Math.max(0, value)) * 1000) / 1000;
}

function formatDate(iso: string): string {
  return iso.slice(0, 10);
}

function str(value: unknown, fallback = 'not stated'): string {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : fallback;
}

function buildMatch(
  ruleCode: string,
  observation: GhostprintObservation,
  options: {
    severity: Severity;
    confidence: number;
    observationStatus: GhostprintObservationStatus;
    title: string;
    trigger: string;
    facts: Record<string, unknown>;
  },
): GhostprintRuleMatch {
  const rule = GHOSTPRINT_RULE_BY_CODE.get(ruleCode);
  if (!rule) throw new Error(`Unknown GHOSTPRINT rule ${ruleCode}.`);
  const remediation = rule.remediation;
  const description =
    `${options.trigger}\n\nEvidence observed: ${observation.evidence}\n` +
    `Source: ${observation.source} (${observation.collectionMethod}) on ${formatDate(observation.observedAt)}. ` +
    `This is an ${options.observationStatus.replace(/_/g, ' ')} finding from authorized observations, not proof of compromise.`;
  return {
    rule,
    observation,
    findingCategory: MISCONFIGURATION_RULES.has(ruleCode) ? 'misconfiguration' : 'identity_exposure',
    severity: options.severity,
    confidence: roundConfidence(options.confidence),
    observationStatus: options.observationStatus,
    title: options.title.slice(0, 200),
    description,
    facts: {
      domain: observation.domain,
      recordType: observation.recordType,
      observedAt: observation.observedAt,
      referenceDate: observation.referenceDate,
      source: observation.source,
      collectionMethod: observation.collectionMethod,
      ...options.facts,
    },
    remediation,
  };
}

/**
 * Evaluate the deterministic GHOSTPRINT rules over validated observations.
 * At most one rule fires per observation, so the same underlying observation
 * never produces duplicate findings.
 */
export function evaluateGhostprintRules(
  observations: GhostprintObservation[],
  options: { maxFindings?: number } = {},
): GhostprintEvaluation {
  const maxFindings = options.maxFindings ?? 1000;
  const matches: GhostprintRuleMatch[] = [];
  const gaps: string[] = [];
  const stats: Record<string, number> = { observationsEvaluated: 0, ruleMatches: 0 };
  let overflow = 0;

  const push = (match: GhostprintRuleMatch) => {
    stats.ruleMatches = (stats.ruleMatches ?? 0) + 1;
    stats[match.rule.code] = (stats[match.rule.code] ?? 0) + 1;
    if (matches.length >= maxFindings) {
      overflow += 1;
      return;
    }
    matches.push(match);
  };

  for (const obs of observations) {
    stats.observationsEvaluated = (stats.observationsEvaluated ?? 0) + 1;
    const meta = obs.metadata;
    const baseConfidence = obs.confidence;
    switch (obs.recordType) {
      case 'public_contact': {
        const contactType = str(meta.contact_type);
        const exposedField = str(meta.exposed_field);
        const value = typeof meta.value === 'string' ? meta.value : null;
        push(
          buildMatch('GP-001', obs, {
            severity: contactType === 'personal' ? 'medium' : 'low',
            confidence: baseConfidence ?? 0.6,
            observationStatus: 'inferred_exposure',
            title: `Public organizational contact exposed on ${obs.domain}`,
            trigger: `Rule GP-001 matched because a public_contact observation records a ${contactType} contact exposed through ${exposedField} on ${obs.domain}.`,
            facts: { contactType, exposedField, maskedValue: value, description: obs.description },
          }),
        );
        break;
      }
      case 'internal_metadata': {
        const classification = str(meta.classification, 'unknown');
        if (classification !== 'internal' && classification !== 'confidential') {
          gaps.push(`Observation at ${obs.domain} (internal_metadata) was not evaluated because its classification is "${classification}".`);
          break;
        }
        const indicator = str(meta.indicator);
        const value = typeof meta.value === 'string' ? meta.value : null;
        if (indicator === 'internal_email' || indicator === 'organizational_identifier') {
          push(
            buildMatch('GP-012', obs, {
              severity: 'medium',
              confidence: baseConfidence ?? 0.65,
              observationStatus: 'inferred_exposure',
              title: `Internal ${indicator.replace(/_/g, ' ')} disclosed on ${obs.domain}`,
              trigger: `Rule GP-012 matched because an internal_metadata observation classified ${classification} records a${indicator === 'internal_email' ? 'n internal email address' : 'n organizational identifier'} exposed on ${obs.domain}.`,
              facts: { indicator, classification, maskedValue: value, description: obs.description },
            }),
          );
        } else {
          push(
            buildMatch('GP-002', obs, {
              severity: 'medium',
              confidence: baseConfidence ?? 0.7,
              observationStatus: 'inferred_exposure',
              title: `Internal ${indicator === 'hostname' ? 'hostname' : 'infrastructure metadata'} disclosed on ${obs.domain}`,
              trigger: `Rule GP-002 matched because an internal_metadata observation classified ${classification} records internal ${indicator} metadata on ${obs.domain}.`,
              facts: { indicator, classification, disclosedValue: value, description: obs.description },
            }),
          );
        }
        break;
      }
      case 'public_document': {
        const classification = str(meta.classification, 'unknown');
        const containsOrg = meta.contains_organizational_info === true;
        if (classification === 'internal' || classification === 'confidential') {
          push(
            buildMatch('GP-011', obs, {
              severity: 'high',
              confidence: baseConfidence ?? 0.75,
              observationStatus: 'observed',
              title: `Sensitive public document observed on ${obs.domain}`,
              trigger: `Rule GP-011 matched because a public_document observation classifies "${str(meta.title)}" as ${classification} while it is publicly located on ${obs.domain}.`,
              facts: { title: str(meta.title), classification, containsOrganizationalInfo: containsOrg, url: typeof meta.url === 'string' ? meta.url : null, description: obs.description },
            }),
          );
        } else if (containsOrg) {
          push(
            buildMatch('GP-004', obs, {
              severity: 'medium',
              confidence: baseConfidence ?? 0.65,
              observationStatus: 'observed',
              title: `Organizational information disclosed in public document on ${obs.domain}`,
              trigger: `Rule GP-004 matched because a public_document observation states that "${str(meta.title)}" contains organizational information and is public.`,
              facts: { title: str(meta.title), classification, containsOrganizationalInfo: true, url: typeof meta.url === 'string' ? meta.url : null, description: obs.description },
            }),
          );
        } else {
          gaps.push(`Public document "${str(meta.title)}" on ${obs.domain} was not flagged: the observation does not state sensitive or organizational content.`);
        }
        break;
      }
      case 'information_disclosure': {
        const disclosed = str(meta.disclosed, 'other');
        push(
          buildMatch('GP-004', obs, {
            severity: disclosed === 'infrastructure' || disclosed === 'organization' ? 'high' : 'medium',
            confidence: baseConfidence ?? 0.75,
            observationStatus: 'observed',
            title: `Organizational information disclosure recorded for ${obs.domain}`,
            trigger: `Rule GP-004 matched because an authorized information_disclosure observation records ${disclosed} information disclosed from ${obs.domain}.`,
            facts: { disclosed, summary: str(meta.summary), description: obs.description },
          }),
        );
        break;
      }
      case 'internal_system_reference': {
        const hostname = str(meta.hostname);
        push(
          buildMatch('GP-002', obs, {
            severity: 'medium',
            confidence: baseConfidence ?? 0.7,
            observationStatus: 'observed',
            title: `Internal hostname or infrastructure reference disclosed on ${obs.domain}`,
            trigger: `Rule GP-002 matched because an internal_system_reference observation records internal ${str(meta.reference_kind, 'hostname')} "${hostname}" referenced in ${str(meta.referenced_in)} on ${obs.domain}.`,
            facts: { hostname, referenceKind: str(meta.reference_kind, 'hostname'), referencedIn: str(meta.referenced_in), description: obs.description },
          }),
        );
        break;
      }
      case 'document_metadata': {
        if (meta.contains_internal_info === true) {
          push(
            buildMatch('GP-003', obs, {
              severity: 'medium',
              confidence: baseConfidence ?? 0.75,
              observationStatus: 'observed',
              title: `Document metadata discloses organizational information on ${obs.domain}`,
              trigger: `Rule GP-003 matched because a document_metadata observation for "${str(meta.title)}" states that internal metadata is present (${Array.isArray(meta.metadata_fields) ? meta.metadata_fields.join(', ') : 'fields not listed'}).`,
              facts: {
                title: str(meta.title),
                metadataFields: Array.isArray(meta.metadata_fields) ? meta.metadata_fields : [],
                classification: str(meta.classification, 'not stated'),
                internalHostname: typeof meta.internal_hostname === 'string' ? meta.internal_hostname : null,
                software: typeof meta.software === 'string' ? meta.software : null,
                description: obs.description,
              },
            }),
          );
        } else {
          gaps.push(`Document metadata for "${str(meta.title)}" on ${obs.domain} was not flagged: the observation does not state internal information.`);
        }
        break;
      }
      case 'dns_observation': {
        const record = str(meta.record, 'other');
        const presence = str(meta.presence, 'not_collected');
        if (presence === 'not_collected') {
          gaps.push(`DNS observation for ${record.toUpperCase()} on ${obs.domain} was not collected. This is an evidence gap, not a finding.`);
          break;
        }
        const selector = typeof meta.selector === 'string' ? meta.selector : null;
        if (record === 'spf') {
          const permissive = meta.permissive === true;
          const allMech = typeof meta.all === 'string' ? meta.all : 'unknown';
          const permissiveAll = allMech === 'pass' || allMech === 'neutral';
          if (presence === 'absent_verified') {
            push(
              buildMatch('GP-005', obs, {
                severity: 'medium',
                confidence: baseConfidence ?? 0.8,
                observationStatus: 'missing_evidence',
                title: `SPF record verified absent for ${obs.domain}`,
                trigger: `Rule GP-005 matched because a dns_observation records a verified absence of an SPF record for ${obs.domain} (presence=absent_verified).`,
                facts: { record: 'spf', presence, verification: 'verified_absence', description: obs.description },
              }),
            );
          } else if (permissive || permissiveAll) {
            push(
              buildMatch('GP-005', obs, {
                severity: 'medium',
                confidence: baseConfidence ?? 0.7,
                observationStatus: 'observed',
                title: `Permissive SPF policy observed for ${obs.domain}`,
                trigger: `Rule GP-005 matched because a dns_observation records an SPF policy for ${obs.domain} that is permissive (permissive=${String(permissive)}, all=${allMech}).`,
                facts: { record: 'spf', presence, permissive, all: allMech, description: obs.description },
              }),
            );
          } else {
            gaps.push(`SPF policy for ${obs.domain} was observed but is not recorded as missing or permissive; no finding was created.`);
          }
        } else if (record === 'dmarc') {
          const policy = typeof meta.policy === 'string' ? meta.policy : null;
          if (presence === 'absent_verified') {
            push(
              buildMatch('GP-006', obs, {
                severity: 'medium',
                confidence: baseConfidence ?? 0.8,
                observationStatus: 'missing_evidence',
                title: `DMARC record verified absent for ${obs.domain}`,
                trigger: `Rule GP-006 matched because a dns_observation records a verified absence of a DMARC record for ${obs.domain} (presence=absent_verified).`,
                facts: { record: 'dmarc', presence, policy: null, description: obs.description },
              }),
            );
          } else if (policy === 'none') {
            push(
              buildMatch('GP-006', obs, {
                severity: 'medium',
                confidence: baseConfidence ?? 0.7,
                observationStatus: 'observed',
                title: `Permissive DMARC policy (p=none) observed for ${obs.domain}`,
                trigger: `Rule GP-006 matched because a dns_observation records an explicit DMARC policy of p=none for ${obs.domain}, which is potentially permissive. This is not proof of spoofing.`,
                facts: { record: 'dmarc', presence, policy, description: obs.description },
              }),
            );
          } else {
            gaps.push(`DMARC policy for ${obs.domain} (${policy ?? 'not stated'}) is not recorded as missing or p=none; no finding was created.`);
          }
        } else if (record === 'dkim') {
          const keyBits = typeof meta.key_bits === 'number' ? meta.key_bits : null;
          if (presence === 'absent_verified') {
            push(
              buildMatch('GP-007', obs, {
                severity: 'low',
                confidence: baseConfidence ?? 0.8,
                observationStatus: 'missing_evidence',
                title: `DKIM record verified absent for ${obs.domain}${selector ? ` (${selector})` : ''}`,
                trigger: `Rule GP-007 matched because a dns_observation records a verified absence of DKIM for ${obs.domain}${selector ? ` selector ${selector}` : ''} (presence=absent_verified).`,
                facts: { record: 'dkim', presence, selector, description: obs.description },
              }),
            );
          } else if (keyBits !== null && keyBits < 1024) {
            push(
              buildMatch('GP-007', obs, {
                severity: 'medium',
                confidence: baseConfidence ?? 0.7,
                observationStatus: 'observed',
                title: `Weak DKIM key size observed for ${obs.domain}${selector ? ` (${selector})` : ''}`,
                trigger: `Rule GP-007 matched because a dns_observation records a DKIM key of ${keyBits} bits for ${obs.domain}${selector ? ` selector ${selector}` : ''}, which is below 1024 bits.`,
                facts: { record: 'dkim', presence, keyBits, selector, description: obs.description },
              }),
            );
          } else {
            gaps.push(`DKIM observation for ${obs.domain} was collected and does not show a verified absence or a weak key; no finding was created.`);
          }
        } else {
          gaps.push(`DNS observation for ${record.toUpperCase()} on ${obs.domain} is stored for coverage only; no GHOSTPRINT rule targets it.`);
        }
        break;
      }
      case 'digital_footprint': {
        const exposure = str(meta.exposure, 'unknown');
        const expectedPublic = meta.expected_public !== false;
        if (exposure === 'public' && expectedPublic === false) {
          const endpoint = typeof meta.endpoint === 'string' ? meta.endpoint : obs.domain;
          push(
            buildMatch('GP-008', obs, {
              severity: 'medium',
              confidence: baseConfidence ?? 0.65,
              observationStatus: 'observed',
              title: `Unexpected public service reference for ${endpoint}`,
              trigger: `Rule GP-008 matched because a digital_footprint observation records a public service reference (${endpoint}${typeof meta.service === 'string' ? `, ${meta.service}` : ''}) that is not expected to be public.`,
              facts: {
                endpoint,
                service: typeof meta.service === 'string' ? meta.service : null,
                exposure,
                expectedPublic: false,
                internalAssetReference: typeof meta.internal_asset_reference === 'string' ? meta.internal_asset_reference : null,
                description: obs.description,
              },
            }),
          );
        } else {
          gaps.push(`Digital footprint record on ${obs.domain} was not flagged: exposure is ${exposure} and expected_public is ${expectedPublic ? 'true' : 'false'}.`);
        }
        break;
      }
      case 'domain_identity': {
        push(
          buildMatch('GP-009', obs, {
            severity: 'low',
            confidence: baseConfidence ?? 0.7,
            observationStatus: 'observed',
            title: `Duplicate or inconsistent ${str(meta.identity_type, 'domain')} identity record for ${obs.domain}`,
            trigger: `Rule GP-009 matched because a domain_identity observation records a ${str(meta.issue, 'duplicate')} ${str(meta.identity_type, 'domain')} identity: canonical "${str(meta.canonical)}" versus observed "${str(meta.observed)}".`,
            facts: {
              identityType: str(meta.identity_type, 'domain'),
              canonical: str(meta.canonical),
              observed: str(meta.observed),
              issue: str(meta.issue, 'duplicate'),
              description: obs.description,
            },
          }),
        );
        break;
      }
      case 'obsolete_record': {
        const lastVerified = typeof meta.last_verified_at === 'string' ? new Date(meta.last_verified_at).getTime() : NaN;
        const reference = new Date(obs.referenceDate).getTime();
        const ageDays = Number.isFinite(lastVerified) && Number.isFinite(reference) ? Math.floor((reference - lastVerified) / 86_400_000) : null;
        if (meta.still_public === true && ageDays !== null && ageDays > 365) {
          push(
            buildMatch('GP-010', obs, {
              severity: 'low',
              confidence: baseConfidence ?? 0.6,
              observationStatus: 'observed',
              title: `Potentially obsolete public ${str(meta.record_kind, 'record')} for ${obs.domain}`,
              trigger: `Rule GP-010 matched because an obsolete_record observation records a public ${str(meta.record_kind, 'record')} last verified on ${formatDate(obs.metadata.last_verified_at as string)} (${ageDays} days before the reference date ${formatDate(obs.referenceDate)}).`,
              facts: {
                recordKind: str(meta.record_kind, 'record'),
                lastVerifiedAt: str(meta.last_verified_at),
                referenceDate: obs.referenceDate,
                ageDays,
                stillPublic: true,
                description: obs.description,
              },
            }),
          );
        } else {
          gaps.push(`Obsolete-record observation on ${obs.domain} was not flagged: it is ${meta.still_public === true ? 'still public but not older than 365 days' : 'not marked as still public'}.`);
        }
        break;
      }
    }
  }

  return { matches, gaps, overflow, stats };
}
