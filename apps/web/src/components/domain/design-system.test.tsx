import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SEVERITY_ORDER } from '@surface/shared';
import { SeverityBadge } from './severity-badge';
import { VerificationBadge, StatusIndicator } from './status-indicator';
import { ConfidenceMeter } from './confidence-meter';
import { FindingCard } from './finding-card';
import { EvidencePanel } from './evidence-panel';
import { RiskPanel } from './risk-panel';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Button } from '@/components/ui/button';
import { simulatedAssessment, simulatedEvidence, simulatedFinding } from '@/fixtures/simulated';

describe('SeverityBadge', () => {
  it('renders the severity label, icon and optional score', () => {
    render(<SeverityBadge severity="critical" score={91} />);
    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText('91')).toBeInTheDocument();
    expect(SEVERITY_ORDER.critical).toBeGreaterThan(SEVERITY_ORDER.high);
  });
});

describe('verification and status indicators', () => {
  it('distinguishes verified facts from hypothetical claims by text, not color alone', () => {
    render(
      <div>
        <VerificationBadge status="verified" />
        <VerificationBadge status="hypothetical" />
        <StatusIndicator status="resolved" />
      </div>,
    );
    expect(screen.getByText('Verified')).toBeInTheDocument();
    expect(screen.getByText('Hypothetical')).toBeInTheDocument();
    expect(screen.getByText('Resolved')).toBeInTheDocument();
  });
});

describe('ConfidenceMeter', () => {
  it('exposes the confidence value as a meter', () => {
    render(<ConfidenceMeter value={0.86} />);
    const meter = screen.getByRole('meter', { name: 'Confidence' });
    expect(meter).toHaveAttribute('aria-valuenow', '86');
    expect(screen.getByText('86%')).toBeInTheDocument();
  });
});

describe('FindingCard', () => {
  it('shows title, severity, verification, source and the simulated label', () => {
    const onSelect = vi.fn();
    render(<FindingCard finding={simulatedFinding} simulated score={simulatedAssessment.score} onSelect={onSelect} />);
    expect(screen.getByText(simulatedFinding.title)).toBeInTheDocument();
    expect(screen.getByText('High')).toBeInTheDocument();
    expect(screen.getByText('Verified')).toBeInTheDocument();
    expect(screen.getByText('Simulated')).toBeInTheDocument();
    expect(screen.getByText(/VULNTRACE/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button'));
    expect(onSelect).toHaveBeenCalledWith(simulatedFinding);
  });
});

describe('EvidencePanel', () => {
  it('shows provenance and a simulated notice', () => {
    render(<EvidencePanel evidence={simulatedEvidence} simulated />);
    expect(screen.getByText(simulatedEvidence[0]!.title)).toBeInTheDocument();
    expect(screen.getByText(/Simulated fixture/)).toBeInTheDocument();
  });

  it('shows an honest empty state when there is no evidence', () => {
    render(<EvidencePanel evidence={[]} />);
    expect(screen.getByText('No evidence attached')).toBeInTheDocument();
  });
});

describe('RiskPanel', () => {
  it('shows the score, the algorithm version and every factor', () => {
    render(<RiskPanel assessment={simulatedAssessment} />);
    expect(screen.getByText(String(simulatedAssessment.score))).toBeInTheDocument();
    expect(screen.getByText(/surface-risk-0\.2/)).toBeInTheDocument();
    expect(screen.getByText('Severity base')).toBeInTheDocument();
    expect(screen.getByText(/Confidence \(reported separately\)/)).toBeInTheDocument();
  });
});

describe('shared states', () => {
  it('renders an empty state with an action', () => {
    const onClick = vi.fn();
    render(<EmptyState title="Nothing here" description="No items." action={<Button onClick={onClick}>Add item</Button>} />);
    fireEvent.click(screen.getByRole('button', { name: 'Add item' }));
    expect(onClick).toHaveBeenCalledOnce();
  });

  it('renders an error state with a retry action', () => {
    const onRetry = vi.fn();
    render(<ErrorState message="Request failed." onRetry={onRetry} />);
    fireEvent.click(screen.getByRole('button', { name: /try again/i }));
    expect(onRetry).toHaveBeenCalledOnce();
    expect(screen.getByRole('alert')).toHaveTextContent('Request failed.');
  });
});
