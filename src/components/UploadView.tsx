import { useEffect, useRef, useState, type DragEvent } from 'react';
import { ArrowUpRight, FileText, FileUp, FolderSearch, ShieldCheck, X } from 'lucide-react';
import type { SampleLogMeta } from '../types/logsense';
import { AnalysisProgressPanel, type PipelineProgressState } from './AnalysisProgressPanel';
import { PageHeader } from './ui/DesignSystem';

interface UploadViewProps {
  samples: SampleLogMeta[];
  geminiConfigured: boolean;
  defaultMode: 'auto' | 'local';
  loading: boolean;
  progress: PipelineProgressState | null;
  onUploadFile: (file: File, mode: 'auto' | 'local') => void;
  onAnalyzePaste: (fileName: string, content: string, mode: 'auto' | 'local') => void;
  onRunSample: (sampleId: string, mode: 'auto' | 'local') => void;
  onCancelAnalysis?: () => void;
}

interface FilePreviewMeta {
  name: string;
  sizeBytes: number;
  ext: string;
  detectedFormat: string;
  estimatedLines: number;
  sampleLines: string[];
}

const SUPPORTED_EXTS = ['log', 'txt', 'csv', 'json', 'jsonl', 'ndjson'];

function detectPreviewFormat(text: string, ext: string): string {
  const sample = text.replace(/^\uFEFF/, '').trimStart();
  if (!sample) return ext.toUpperCase();
  if (sample.startsWith('[')) return 'JSON Array';
  const firstLines = sample.split(/\r?\n/).filter((l) => l.trim().length > 0).slice(0, 5);
  if (firstLines.length > 0 && firstLines.every((l) => l.trim().startsWith('{') && l.trim().endsWith('}'))) {
    return 'JSON Lines (NDJSON)';
  }
  if (sample.startsWith('{') && (ext === 'json' || firstLines.length > 1)) {
    return 'Structured JSON';
  }
  if (ext === 'csv') return 'CSV Telemetry';
  if (firstLines.length >= 2) {
    const header = firstLines[0].toLowerCase();
    if (header.includes(',') && (header.includes('timestamp') || header.includes('level') || header.includes('message'))) {
      return 'CSV Telemetry';
    }
  }
  if (firstLines.some((l) => /^<\d{1,3}>1\s+\d{4}-\d{2}-\d{2}T|^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+/.test(l))) {
    return 'Syslog';
  }
  if (firstLines.some((l) => /^\S+\s+\S+\s+\S+\s+\[\d{1,2}\/[A-Za-z]{3}\/\d{4}:/.test(l))) {
    return 'Web Access (CLF)';
  }
  if (firstLines.some((l) => /\b(level|ts|time|msg)=\S+/.test(l))) {
    return 'Logfmt';
  }
  return ext === 'txt' ? 'Plain Text Log' : 'Application Text Log';
}

export function UploadView({
  samples,
  geminiConfigured,
  defaultMode,
  loading,
  progress,
  onUploadFile,
  onAnalyzePaste,
  onRunSample,
  onCancelAnalysis,
}: UploadViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [inputTab, setInputTab] = useState<'file' | 'paste'>('file');
  const [analysisMode, setAnalysisMode] = useState<'auto' | 'local'>(
    geminiConfigured ? defaultMode : 'local'
  );
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [filePreview, setFilePreview] = useState<FilePreviewMeta | null>(null);
  const [pasteFileName, setPasteFileName] = useState('service-incident.log');
  const [pasteContent, setPasteContent] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  // Keep engine selection synced once health status / workspace defaults resolve
  useEffect(() => {
    setAnalysisMode(geminiConfigured ? defaultMode : 'local');
  }, [geminiConfigured, defaultMode]);

  const validateAndSelectFile = (file: File) => {
    setLocalError(null);
    const ext = file.name.toLowerCase().split('.').pop() ?? '';
    if (!SUPPORTED_EXTS.includes(ext)) {
      setLocalError(
        `Unsupported format (.${ext || 'unknown'}). Please select a .log, .txt, .csv, .json, .jsonl, or .ndjson file.`
      );
      setSelectedFile(null);
      setFilePreview(null);
      return;
    }
    if (file.size === 0) {
      setLocalError('The selected file is empty.');
      setSelectedFile(null);
      setFilePreview(null);
      return;
    }
    if (file.size > 15 * 1024 * 1024) {
      setLocalError('File exceeds the 15 MB maximum upload limit.');
      setSelectedFile(null);
      setFilePreview(null);
      return;
    }

    const slice = file.slice(0, 128 * 1024);
    const binReader = new FileReader();
    binReader.onload = () => {
      const buf = binReader.result instanceof ArrayBuffer ? new Uint8Array(binReader.result) : null;
      if (buf && buf.includes(0)) {
        setLocalError(
          'Binary files are not supported. Please select a UTF-8 text or structured JSON log file.'
        );
        setSelectedFile(null);
        setFilePreview(null);
        return;
      }

      setSelectedFile(file);
      const text = buf ? new TextDecoder('utf-8', { fatal: false }).decode(buf) : '';
      const lines = text
        .replace(/\r\n/g, '\n')
        .split('\n')
        .filter((l) => l.trim().length > 0);
      const avgBytesPerLine = lines.length > 0 ? slice.size / lines.length : 120;
      const estimatedLines =
        file.size <= slice.size
          ? lines.length
          : Math.max(lines.length, Math.round(file.size / Math.max(30, avgBytesPerLine)));

      setFilePreview({
        name: file.name,
        sizeBytes: file.size,
        ext: ext.toUpperCase(),
        detectedFormat: detectPreviewFormat(text, ext),
        estimatedLines,
        sampleLines: lines.slice(0, 6).map((l) => l.slice(0, 180)),
      });
    };
    binReader.readAsArrayBuffer(slice);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) validateAndSelectFile(file);
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Upload application logs"
        description="Supports .log, .txt, .csv, .json, .jsonl, and .ndjson files up to 15 MB. Automatically detects log format, extracts structured fields, and opens the incident timeline."
      />

      {loading && progress && (
        <AnalysisProgressPanel progress={progress} onCancel={onCancelAnalysis} />
      )}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Log input source
            </h2>

            <div className="flex items-center gap-0.5 rounded-md bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5 border border-[#e3e7ed] dark:border-[#232936]">
              <button
                type="button"
                aria-pressed={inputTab === 'file'}
                onClick={() => setInputTab('file')}
                className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  inputTab === 'file'
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                }`}
              >
                File upload
              </button>
              <button
                type="button"
                aria-pressed={inputTab === 'paste'}
                onClick={() => setInputTab('paste')}
                className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  inputTab === 'paste'
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                }`}
              >
                Paste logs
              </button>
            </div>
          </div>

          {localError && (
            <div
              role="alert"
              className="rounded-md border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300"
            >
              {localError}
            </div>
          )}

          {inputTab === 'file' ? (
            <div className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
                className={`flex flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-12 text-center transition-colors duration-150 ${
                  dragActive
                    ? 'border-blue-500 bg-blue-500/10'
                    : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10]'
                }`}
              >
                <FileUp className="h-8 w-8 text-blue-600 dark:text-blue-400" />
                <p className="mt-3 text-sm font-medium text-neutral-900 dark:text-white">
                  Drop a log file here
                </p>
                <p className="mt-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
                  Plain text, JSON arrays/objects, JSON-lines, syslog, logfmt, CLF, CSV, and stack traces
                </p>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="mt-4 inline-flex items-center gap-2 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-4 py-2 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500"
                >
                  <FolderSearch className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                  Browse files
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".log,.txt,.csv,.json,.jsonl,.ndjson"
                  className="sr-only"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) validateAndSelectFile(f);
                    // Allow re-selecting the exact same file after clearing
                    e.target.value = '';
                  }}
                />
              </div>

              {filePreview && (
                <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-4 space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <FileText className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
                      <div className="min-w-0">
                        <p className="truncate font-mono text-xs font-semibold text-neutral-900 dark:text-white">
                          {filePreview.name}
                        </p>
                        <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                          {filePreview.detectedFormat} · {(filePreview.sizeBytes / 1024).toFixed(1)} KB · ~
                          {filePreview.estimatedLines.toLocaleString()} lines
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedFile(null);
                        setFilePreview(null);
                      }}
                      aria-label="Clear selected file"
                      className="rounded p-1 text-neutral-500 dark:text-[#8693ab] hover:bg-neutral-200 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>

                  {filePreview.sampleLines.length > 0 && (
                    <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-white dark:bg-[#10131a] p-3 font-mono text-[11px] text-neutral-700 dark:text-[#c7d0e0] space-y-1 overflow-x-auto">
                      {filePreview.sampleLines.map((line, i) => (
                        <div key={i} className="truncate">
                          <span className="mr-2 text-neutral-400 dark:text-[#7a869e] select-none">
                            {i + 1}
                          </span>
                          {line}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-4">
                <span className="inline-flex items-center gap-1.5 text-xs text-neutral-600 dark:text-[#94a0b8]">
                  <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  Secret redaction enabled automatically
                </span>
                <button
                  type="button"
                  disabled={!selectedFile || loading}
                  onClick={() => selectedFile && onUploadFile(selectedFile, analysisMode)}
                  className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0"
                >
                  {loading ? 'Analyzing...' : 'Start investigation'}
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label
                  htmlFor="paste-file-name"
                  className="block text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] mb-1.5"
                >
                  Log source label
                </label>
                <input
                  id="paste-file-name"
                  type="text"
                  value={pasteFileName}
                  onChange={(e) => setPasteFileName(e.target.value)}
                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3 py-2 font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] focus:border-blue-500 focus:outline-none"
                  placeholder="api-server.log"
                />
              </div>
              <div>
                <label
                  htmlFor="paste-log-content"
                  className="block text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] mb-1.5"
                >
                  Raw log output
                </label>
                <textarea
                  id="paste-log-content"
                  rows={10}
                  value={pasteContent}
                  onChange={(e) => setPasteContent(e.target.value)}
                  placeholder="2026-12-21T09:14:20Z ERROR [order-service] ConnectionAcquireTimeoutError..."
                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3 font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#7a869e] focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={!pasteContent.trim() || loading}
                  onClick={() =>
                    onAnalyzePaste(
                      pasteFileName.trim() || 'pasted.log',
                      pasteContent,
                      analysisMode
                    )
                  }
                  className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0"
                >
                  {loading ? 'Analyzing...' : 'Analyze pasted logs'}
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Analysis Engine Selection */}
        <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-5 space-y-4">
          <div>
            <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Analysis engine
            </h2>
            <p className="mt-0.5 text-xs text-neutral-600 dark:text-[#94a0b8]">
              Select how root cause explanations are generated after parsing and clustering.
            </p>
          </div>

          <div className="space-y-2.5">
            <button
              type="button"
              aria-pressed={analysisMode === 'auto'}
              onClick={() => setAnalysisMode('auto')}
              className={`w-full rounded-md border p-3.5 text-left transition-colors duration-150 ${
                analysisMode === 'auto'
                  ? 'border-blue-500 bg-blue-500/10'
                  : 'border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] hover:border-neutral-400 dark:hover:border-[#2f3747]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-neutral-900 dark:text-white">
                  Gemini AI + ML correlation
                </span>
                <span className="text-[11px] font-mono text-blue-600 dark:text-blue-400">
                  {geminiConfigured ? 'Ready' : 'Fallback'}
                </span>
              </div>
              <p className="mt-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
                Synthesizes evidence, observations, and debugging guidance with Gemini.
              </p>
            </button>

            <button
              type="button"
              aria-pressed={analysisMode === 'local'}
              onClick={() => setAnalysisMode('local')}
              className={`w-full rounded-md border p-3.5 text-left transition-colors duration-150 ${
                analysisMode === 'local'
                  ? 'border-blue-500 bg-blue-500/10'
                  : 'border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] hover:border-neutral-400 dark:hover:border-[#2f3747]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-neutral-900 dark:text-white">
                  Local rule-based mode
                </span>
                <span className="text-[11px] font-mono text-neutral-500 dark:text-[#8693ab]">
                  Offline
                </span>
              </div>
              <p className="mt-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
                Deterministic signature matching, TF-IDF clustering, and Z-score spikes.
              </p>
            </button>
          </div>
        </div>
      </div>

      {/* Sample Logs */}
      <section className="space-y-3">
        <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
          Sample log scenarios
        </h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {samples.map((sample) => (
            <div
              key={sample.id}
              className="flex flex-col justify-between rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 transition-colors hover:border-[#cfd6e1] dark:hover:border-[#2f3747]"
            >
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-xs text-neutral-500 dark:text-[#8693ab]">
                  <span className="font-medium text-blue-600 dark:text-blue-400">
                    {sample.category}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                </div>
                <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                  {sample.title}
                </h3>
                <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                  {sample.description}
                </p>
              </div>
              <div className="mt-3.5 flex items-center justify-between border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2.5">
                <span className="truncate font-mono text-[11px] text-neutral-500 dark:text-[#7a869e] max-w-[170px]">
                  {sample.fileName}
                </span>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => onRunSample(sample.id, analysisMode)}
                  className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  Analyze
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
