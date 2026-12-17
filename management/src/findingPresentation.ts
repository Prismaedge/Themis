import type { BrowserEvidence, Finding } from './types'

export function browserEvidencePresentation(evidence: BrowserEvidence): { title: string; explanation: string } {
  const artifact = evidence.artifact_kind === 'attachment' ? 'original file' : 'prompt'
  const coverage = evidence.coverage === 'full' ? 'fully inspected' : `inspection ${evidence.coverage.replaceAll('_', ' ')}`
  if (evidence.correlation_state === 'matched') {
    return {
      title: 'Browser sensor observation',
      explanation: `Supporting evidence: the ${artifact} observed before provider encoding was ${coverage}; the mediated network decision remains primary.`,
    }
  }
  if (evidence.correlation_state === 'ambiguous') {
    return {
      title: 'Ambiguous browser observation',
      explanation: `Multiple attempts share this content identity, so the ${artifact} was not automatically merged with a network session. No unique primary relationship is claimed.`,
    }
  }
  if (evidence.correlation_state === 'superseded') {
    return {
      title: 'Superseded browser observation',
      explanation: `A later attempt with the same content identity is the primary observation for the linked network session. This earlier ${artifact} inspection remains audit evidence but does not create another session or prove delivery.`,
    }
  }
  return {
    title: 'Unmatched browser observation',
    explanation: `The ${artifact} was ${coverage} by the browser sensor but was not linked to a unique mediated network event. It remains separate and does not prove delivery.`,
  }
}

export type SessionFinding = Finding & { id: string }
export interface SupportingEvidence {
  finding: SessionFinding
  reason: string
}
export interface FindingPresentation {
  grouped: boolean
  primary: SessionFinding[]
  supporting: SupportingEvidence[]
}

export function supportingEvidenceReason(finding: SessionFinding): string {
  const rule = finding.rule_id || finding.kind
  switch (rule) {
    case 'healthcare-phi-pii:dlp-phi-phone-us':
      return 'The phone-shaped pattern rule matched values in the same inspected attachment. This indicates possible personal contact data and supports the primary upload finding; it is not a separate data movement.'
    case 'Credit Card Number':
      return 'The card-number rule matched card-shaped values in the same inspected attachment, including Luhn-valid patterns where applicable. This supports possible financial-data exposure and is not a separate data movement.'
    default:
      return `${rule} matched the same session. It is retained as supporting rule evidence because the structured attachment finding already describes the upload; it does not represent a separate upload.`
  }
}

export function presentSessionFindings(findings: SessionFinding[]): FindingPresentation {
  const primaryIndex = findings.findIndex((finding) => finding.attachment)
  if (primaryIndex < 0) return { grouped: false, primary: findings, supporting: [] }
  return {
    grouped: true,
    primary: [findings[primaryIndex]],
    supporting: findings.filter((_, index) => index !== primaryIndex).map((finding) => ({ finding, reason: supportingEvidenceReason(finding) })),
  }
}
