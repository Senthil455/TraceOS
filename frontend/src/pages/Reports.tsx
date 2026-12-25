import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowDownToLine, CheckCircle2, FileText, FileWarning, Fingerprint, Loader2, RefreshCw, ShieldCheck, XCircle } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { InvestigationSummary, Paginated, ReportMeta } from '../types';
import { EmptyState, ErrorBanner, Notice, PageHeader, Panel, Spinner, StatusBadge, cx, formatDate, formatFullDate, shortHash } from '../components/ui';

interface VerifyResult {
  valid: boolean;
  expected_sha256: string;
  actual_sha256: string;
  algorithm: string;
  bytes: number;
  note: string;
}

const FORMAT_STYLES: Record<string, string> = {
  html: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-200',
  markdown: 'border-violet-500/30 bg-violet-500/10 text-violet-200',
  json: 'border-amber-500/30 bg-amber-500/10 text-amber-200',
  pdf: 'border-rose-500/30 bg-rose-500/10 text-rose-200',
};

export default function Reports() {
  const [reports, setReports] = useState<ReportMeta[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [report, setReport] = useState<ReportMeta | null>(null);
  const [loading, setLoading] = useState(true);
  const [reportLoading, setReportLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [investigationId, setInvestigationId] = useState('');
  const [format, setFormat] = useState<'html' | 'markdown' | 'json' | 'pdf'>('html');
  const [generating, setGenerating] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<VerifyResult | null>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      const [reportList, invList] = await Promise.all([api.get<Paginated<ReportMeta>>('/api/reports'), api.get<Paginated<InvestigationSummary>>('/api/investigations?limit=60')]);
      setReports(reportList.items);
      const eligible = invList.items.filter((item) => item.status === 'completed' || item.status === 'failed');
      setInvestigations(eligible);
      setInvestigationId((current) => current || eligible[0]?.id || '');
      setSelectedId((current) => current || reportList.items[0]?.id || null);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load reports.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (!selectedId) {
      setReport(null);
      return;
    }
    let active = true;
    setReportLoading(true);
    setVerification(null);
    api
      .get<ReportMeta>(`/api/reports/${encodeURIComponent(selectedId)}`)
      .then((data) => {
        if (active) setReport(data);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof ApiError ? err.message : 'Could not load report.');
      })
      .finally(() => {
        if (active) setReportLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedId]);

  async function generate(event: React.FormEvent) {
    event.preventDefault();
    if (!investigationId) return;
    setGenerating(true);
    setError(null);
    try {
      const created = await api.post<ReportMeta>(`/api/reports/${investigationId}`, { format });
      setReports((current) => [created, ...current]);
      setSelectedId(created.id);
      setVerification(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Report generation failed.');
    } finally {
      setGenerating(false);
    }
  }

  async function download() {
    if (!report) return;
    setDownloading(true);
    setError(null);
    try {
      await api.downloadReport(report.id, report.filename);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Download failed.');
    } finally {
      setDownloading(false);
    }
  }

  async function verify() {
    if (!report) return;
    setVerifying(true);
    setError(null);
    try {
      const result = await api.get<VerifyResult>(`/api/reports/${report.id}/verify`);
      setVerification(result);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Integrity verification failed.');
    } finally {
      setVerifying(false);
    }
  }

  const selectedInvestigation = investigations.find((item) => item.id === investigationId);

  return (
    <>
      <PageHeader
        eyebrow="Evidence reporting"
        title="Investigation Reports"
        description="Generate sealed reports from stored investigations. Every report records a SHA-256 hash that you can recompute or verify here."
        actions={<button className="btn-ghost" onClick={() => void loadList()}><RefreshCw className="h-4 w-4" /> Refresh</button>}
      />

      {error && <ErrorBanner message={error} onRetry={() => void loadList()} />}

      <Panel className="mb-5" title="Generate a sealed report" subtitle="Reports are built from the stored investigation, findings and evidence references. PDF requires ReportLab on the backend.">
        <form onSubmit={generate} className="grid gap-3 lg:grid-cols-[1.7fr_0.7fr_auto] lg:items-end">
          <label>
            <span className="label">Investigation</span>
            <select className="input" value={investigationId} onChange={(event) => setInvestigationId(event.target.value)} disabled={investigations.length === 0}>
              {investigations.length === 0 && <option value="">No finished investigations available</option>}
              {investigations.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.status === 'completed' ? 'Completed' : 'Failed'} · {item.engine} · {item.question.slice(0, 90)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span className="label">Format</span>
            <select className="input" value={format} onChange={(event) => setFormat(event.target.value as 'html' | 'markdown' | 'json' | 'pdf')}>
              <option value="html">HTML — print-ready document</option>
              <option value="markdown">Markdown — portable text</option>
              <option value="json">JSON — structured evidence</option>
              <option value="pdf">PDF — sealed file</option>
            </select>
          </label>
          <button type="submit" className="btn-primary" disabled={generating || !investigationId}>
            {generating ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileText className="h-4 w-4" />}
            {generating ? 'Generating…' : 'Generate report'}
          </button>
        </form>
        {selectedInvestigation && (
          <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
            Selected investigation <span className="font-mono text-slate-400">{selectedInvestigation.id}</span> · {selectedInvestigation.evidence_count || 0} evidence references · confidence {selectedInvestigation.confidence || 'low'}.{' '}
            <Link to={`/investigations?id=${selectedInvestigation.id}`} className="font-semibold text-cyan-300 hover:text-cyan-200">Open investigation</Link>
          </p>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[400px_minmax(0,1fr)]">
        <Panel title={`Stored reports (${reports.length})`} subtitle="Newest first. Select a report to preview it." bodyClassName="p-0">
          {loading ? (
            <Spinner label="Loading sealed reports…" />
          ) : reports.length === 0 ? (
            <div className="p-5"><EmptyState title="No reports generated yet" description="Finish an investigation, then generate HTML, Markdown, JSON or PDF here." icon={<FileText className="h-6 w-6" />} /></div>
          ) : (
            <div className="max-h-[760px] divide-y divide-edge/50 overflow-y-auto">
              {reports.map((item) => (
                <button key={item.id} onClick={() => setSelectedId(item.id)} className={cx('w-full px-4 py-3.5 text-left hover:bg-ink-800/50', selectedId === item.id && 'bg-cyan-500/[0.07]')}>
                  <div className="flex items-start justify-between gap-2">
                    <span className={cx('rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.08em]', FORMAT_STYLES[item.format] || 'border-edge text-slate-300')}>{item.format}</span>
                    <span className="text-[11px] text-slate-500">{formatDate(item.created_at, true)}</span>
                  </div>
                  <p className="mt-2 break-all font-mono text-[11px] leading-relaxed text-slate-200">{item.filename}</p>
                  <p className="mt-1.5 break-all font-mono text-[10px] text-slate-500">SHA-256 {shortHash(item.content_hash, 28)}</p>
                  <p className="mt-1 text-[11px] text-slate-500">Investigation <span className="font-mono">{item.investigation_id}</span></p>
                </button>
              ))}
            </div>
          )}
        </Panel>

        <div className="min-w-0">
          {!selectedId ? (
            <Panel><EmptyState title="Select a report" description="Generated reports can be previewed, downloaded and integrity-checked here." icon={<FileText className="h-7 w-7" />} /></Panel>
          ) : reportLoading && !report ? (
            <Panel><Spinner label="Loading report content…" /></Panel>
          ) : report ? (
            <div className="space-y-5">
              <Panel
                title={report.filename}
                subtitle={`Investigation ${report.investigation_id} · ${formatFullDate(report.created_at)}`}
                actions={
                  <>
                    <button className="btn-ghost px-2.5 py-1.5 text-xs" onClick={() => void verify()} disabled={verifying}>
                      {verifying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Fingerprint className="h-3.5 w-3.5" />} Verify hash
                    </button>
                    <button className="btn-primary px-2.5 py-1.5 text-xs" onClick={() => void download()} disabled={downloading}>
                      {downloading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ArrowDownToLine className="h-3.5 w-3.5" />} Download
                    </button>
                  </>
                }
              >
                <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-start">
                  <div className="min-w-0 rounded-lg border border-edge bg-ink-900/60 p-3.5">
                    <p className="label">Sealed SHA-256</p>
                    <p className="break-all font-mono text-[11px] leading-relaxed text-slate-200">{report.content_hash}</p>
                  </div>
                  <div className="rounded-lg border border-edge bg-ink-900/60 px-3.5 py-3 text-right">
                    <p className="label">Format</p>
                    <span className={cx('inline-block rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.08em]', FORMAT_STYLES[report.format] || 'border-edge text-slate-300')}>{report.format}</span>
                  </div>
                </div>
                {verification && (
                  <div className={cx('mt-4 rounded-lg border p-4', verification.valid ? 'border-emerald-500/25 bg-emerald-500/[0.05]' : 'border-rose-500/35 bg-rose-500/[0.07]')}>
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                      {verification.valid ? <CheckCircle2 className="h-4 w-4 text-emerald-400" /> : <XCircle className="h-4 w-4 text-rose-400" />}
                      {verification.valid ? 'Integrity check passed' : 'Integrity check FAILED — report bytes changed'}
                    </div>
                    <dl className="mt-3 space-y-2 text-[11px]">
                      <div><dt className="text-slate-500">Expected SHA-256</dt><dd className="break-all font-mono text-slate-300">{verification.expected_sha256}</dd></div>
                      <div><dt className="text-slate-500">Actual SHA-256</dt><dd className="break-all font-mono text-slate-300">{verification.actual_sha256}</dd></div>
                      <div><dt className="text-slate-500">Size</dt><dd className="text-slate-300">{verification.bytes.toLocaleString()} bytes · {verification.algorithm}</dd></div>
                    </dl>
                    <p className="mt-2 text-[11px] leading-relaxed text-slate-500">{verification.note}</p>
                  </div>
                )}
                <div className="mt-4">
                  <Notice tone="warn">AI-generated causal explanations and correlations are hypotheses that require human verification. A matching report hash only shows the file was not changed after generation.</Notice>
                </div>
              </Panel>

              <Panel title="Report preview" subtitle={report.format === 'html' ? 'Rendered in a sandboxed frame with scripts blocked.' : report.format === 'pdf' ? 'PDF files are downloaded for viewing.' : 'Stored report content.'} bodyClassName="p-0">
                {report.format === 'html' && report.content ? (
                  <iframe title={`Report preview ${report.id}`} sandbox="" srcDoc={report.content} className="h-[760px] w-full rounded-b-xl border-0 bg-white" />
                ) : report.format === 'pdf' ? (
                  <div className="p-6">
                    <EmptyState title="PDF report stored as a sealed file" description="Use Download to open the PDF locally. The SHA-256 hash above is computed over the PDF bytes, and Verify hash checks the stored file." icon={<FileWarning className="h-7 w-7" />} />
                  </div>
                ) : report.format === 'json' && report.content ? (
                  <pre className="max-h-[760px] overflow-auto rounded-b-xl bg-ink-950 p-5 font-mono text-[11.5px] leading-relaxed text-slate-300">{JSON.stringify(JSON.parse(report.content), null, 2)}</pre>
                ) : (
                  <pre className="max-h-[760px] overflow-auto whitespace-pre-wrap rounded-b-xl bg-ink-950 p-5 font-mono text-[11.5px] leading-relaxed text-slate-300">{report.content || 'Content is not available in the database.'}</pre>
                )}
              </Panel>
            </div>
          ) : (
            <Panel><EmptyState title="Report unavailable" description="Select another report or generate a new one." /></Panel>
          )}
        </div>
      </div>
    </>
  );
}
