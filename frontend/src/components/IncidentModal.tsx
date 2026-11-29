import React, { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ExternalLink,
  GitPullRequest,
  Terminal,
  X,
} from 'lucide-react';
import { api, IncidentReport } from '../api';

interface IncidentModalProps {
  incident: IncidentReport;
  onClose: () => void;
  onUpdated: (incident: IncidentReport) => void;
}

export const IncidentModal: React.FC<IncidentModalProps> = ({
  incident,
  onClose,
  onUpdated,
}) => {
  const [approving, setApproving] = useState(false);
  const [dismissing, setDismissing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleApproveAndPR = async () => {
    setError(null);
    setApproving(true);
    try {
      const res = await api.approveIncident(incident.id);
      onUpdated(res.incident);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create branch and PR');
    } finally {
      setApproving(false);
    }
  };

  const handleDismiss = async () => {
    setError(null);
    setDismissing(true);
    try {
      const res = await api.dismissIncident(incident.id);
      onUpdated(res.incident);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to dismiss incident');
    } finally {
      setDismissing(false);
    }
  };

  const diffLines = (incident.proposed_patch?.diff || '').split('\n');
  const sentryDetails = incident.sentry_error_details;
  const sentryIssues = sentryDetails?.issues || [];
  const sentryLocation = sentryDetails?.file_path
    ? `${sentryDetails.file_path}:${sentryDetails.line_number ?? '?'}`
    : null;

  const stacktraceLines: string[] = [];
  if (sentryDetails?.stack_trace) {
    stacktraceLines.push(...sentryDetails.stack_trace.split('\n'));
  } else {
    for (const iss of sentryIssues) {
      for (const exc of iss.exceptions || []) {
        stacktraceLines.push(`${exc.type || 'Exception'}: ${exc.value || ''}`);
        for (const f of exc.frames || []) {
          stacktraceLines.push(
            `  at ${f.function || '<anonymous>'} (${f.filename || 'unknown'}:${f.lineNo ?? '?'})`
          );
        }
      }
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span
                className={`badge ${
                  incident.severity === 'CRITICAL'
                    ? 'badge-danger'
                    : incident.severity === 'HIGH'
                      ? 'badge-warning'
                      : 'badge-indigo'
                }`}
              >
                {incident.severity}
              </span>
              <span className="badge badge-neutral mono">INC-{incident.id}</span>
              <span
                className={`badge ${
                  incident.status === 'pr_opened'
                    ? 'badge-healthy'
                    : incident.status === 'pending_approval'
                      ? 'badge-warning'
                      : 'badge-neutral'
                }`}
              >
                {incident.status.replace('_', ' ').toUpperCase()}
              </span>
            </div>
            <h2 style={{ fontSize: 15, fontWeight: 600 }}>{incident.title}</h2>
            <div className="card-subtitle mono">
              triggered={incident.triggered_at}
            </div>
          </div>

          <button className="btn btn-ghost btn-sm" onClick={onClose} aria-label="Close">
            <X size={15} />
          </button>
        </div>

        {error && (
          <div className="alert alert-error">
            <AlertCircle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        {incident.pr_url && (
          <div className="alert alert-success" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
              <GitPullRequest size={14} />
              <span className="mono">
                branch={incident.pr_branch} · PR #{incident.pr_number} opened
              </span>
            </div>
            <a
              href={incident.pr_url}
              target="_blank"
              rel="noreferrer"
              className="btn btn-sm btn-emerald"
            >
              Open PR <ExternalLink size={12} />
            </a>
          </div>
        )}

        {/* Analysis Summary */}
        <div className="card card-compact" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <div className="card-subtitle mono" style={{ textTransform: 'uppercase', marginBottom: 3 }}>
              WHAT HAPPENED
            </div>
            <p style={{ fontSize: 12.5, lineHeight: 1.55 }}>{incident.summary}</p>
          </div>
          <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 10 }}>
            <div className="card-subtitle mono" style={{ textTransform: 'uppercase', marginBottom: 3 }}>
              ROOT CAUSE (incident_analyzer.py)
            </div>
            <p style={{ fontSize: 12.5, lineHeight: 1.55 }}>{incident.root_cause}</p>
          </div>
        </div>

        {/* Stack Trace Code Panel */}
        <div className="code-panel">
          <div className="code-panel-header">
            <span className="mono">
              STACK TRACE &amp; SENTRY LOGS{sentryLocation ? ` · ${sentryLocation}` : ''}
            </span>
            <span className="card-subtitle mono">
              {sentryIssues.length} issue(s)
            </span>
          </div>
          {stacktraceLines.length > 0 ? (
            <div className="code-box">{stacktraceLines.join('\n')}</div>
          ) : (
            <div style={{ padding: 12 }}>
              <div className="empty-state">
                <span>
                  {incident.sentry_error_details?.reason ||
                    'No Sentry stack trace frames were returned for this incident window.'}
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Patch Diff Code Panel */}
        <div className="code-panel">
          <div className="code-panel-header">
            <span className="mono">
              PATCH DIFF · {incident.proposed_patch?.file_path || 'none'}
            </span>
            {incident.sandbox_result && (
              <span
                className={`badge ${incident.sandbox_result.passed ? 'badge-healthy' : 'badge-danger'}`}
              >
                <CheckCircle2 size={11} />
                sandbox {incident.sandbox_result.tests_passed ?? 0}/{incident.sandbox_result.tests_run ?? 0}
              </span>
            )}
          </div>
          {incident.proposed_patch?.diff ? (
            <div className="code-box">
              {diffLines.map((line, i) => {
                if (line.startsWith('+') && !line.startsWith('+++')) {
                  return (
                    <span key={i} className="diff-add">
                      {line}
                    </span>
                  );
                }
                if (line.startsWith('-') && !line.startsWith('---')) {
                  return (
                    <span key={i} className="diff-del">
                      {line}
                    </span>
                  );
                }
                if (line.startsWith('@@')) {
                  return (
                    <span key={i} className="diff-hunk">
                      {line}
                    </span>
                  );
                }
                return <div key={i}>{line}</div>;
              })}
            </div>
          ) : (
            <div style={{ padding: 12 }}>
              <div className="empty-state">No patch diff generated.</div>
            </div>
          )}
        </div>

        {/* Sandbox Logs */}
        {incident.sandbox_result?.logs && incident.sandbox_result.logs.length > 0 && (
          <div className="code-panel">
            <div className="code-panel-header">
              <span className="mono" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Terminal size={12} /> SANDBOX VERIFICATION LOG
              </span>
              <span className="card-subtitle mono">{incident.sandbox_result.regression_check}</span>
            </div>
            <div className="code-box" style={{ maxHeight: 130 }}>
              {incident.sandbox_result.logs.join('\n')}
            </div>
          </div>
        )}

        {/* Approval Footer */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: 4 }}>
          <button
            className="btn btn-ghost btn-sm"
            onClick={handleDismiss}
            disabled={dismissing || incident.status === 'pr_opened' || incident.status === 'dismissed'}
          >
            {dismissing ? 'Dismissing...' : 'Dismiss'}
          </button>

          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-sm" onClick={onClose}>
              Close
            </button>
            {incident.status === 'pending_approval' && (
              <button
                className="btn btn-sm btn-emerald"
                onClick={handleApproveAndPR}
                disabled={approving}
              >
                <GitPullRequest size={13} />
                {approving ? 'Creating Branch & PR...' : 'Approve Fix & Open PR'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
