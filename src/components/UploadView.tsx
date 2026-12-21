import { useRef, useState, type DragEvent } from 'react';
import { ArrowUpRight, FileText, FileUp, FolderSearch, ShieldCheck, Terminal, X } from 'lucide-react';
import type { SampleLogMeta } from '../types/logsense';
import { AnalysisProgressPanel, type PipelineProgressState } from './AnalysisProgressPanel';

interface UploadViewProps {
  samples: SampleLogMeta[];
  geminiConfigured: boolean;
  defaultMode: 'auto' | 'local';
  loading: boolean;
  progress: PipelineProgressState | null;
  onUploadFile: (file: File, mode: 'auto' | 'local') => void;
  onAnalyzePaste: (fileName: string, content: string, mode: 'auto' | 'local') => void;
  onRunSample: (sampleId: string, mode: 'auto' | 'local') => void;
}

interface FilePreviewMeta {
  name: string;
  sizeBytes: number;
  ext: string;
  estimatedLines: number;
  sampleLines: string[];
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

  const validateAndSelectFile = (file: File) => {
    setLocalError(null);
    const ext = file.name.toLowerCase().split('.').pop() ?? '';
    if (!['log', 'txt', 'csv'].includes(ext)) {
      setLocalError('Unsupported format. Please select a .log, .txt, or .csv file.');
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

    setSelectedFile(file);

    const slice = file.slice(0, 128 * 1024);
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      const lines = text.replace(/\r\n/g, '\n').split('\n').filter((l) => l.trim().length > 0);
      const avgBytesPerLine = lines.length > 0 ? slice.size / lines.length : 120;
      const estimatedLines =
        file.size <= slice.size
          ? lines.length
          : Math.max(lines.length, Math.round(file.size / Math.max(30, avgBytesPerLine)));

      setFilePreview({
        name: file.name,
        sizeBytes: file.size,
        ext: ext.toUpperCase(),
        estimatedLines,
        sampleLines: lines.slice(0, 6).map((l) => l.slice(0, 180)),
      });
    };
    reader.readAsText(slice);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) validateAndSelectFile(file);
  };

  return (
    <div className="space-y-8">
      {loading && progress && <AnalysisProgressPanel progress={progress} />}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-6 space-y-5 shadow-xs dark:shadow-none">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
                New Investigation
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Upload <span className="font-mono text-slate-800 dark:text-slate-300">.log</span>,{' '}
                <span className="font-mono text-slate-800 dark:text-slate-300">.txt</span>, or{' '}
                <span className="font-mono text-slate-800 dark:text-slate-300">.csv</span> logs up to 15 MB. You will be taken directly to the Investigation Workspace once complete.
              </p>
            </div>

            <div className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-[#090d16] p-1 border border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setInputTab('file')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  inputTab === 'file'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                File Upload
              </button>
              <button
                type="button"
                onClick={() => setInputTab('paste')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  inputTab === 'paste'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Paste Raw Logs
              </button>
            </div>
          </div>

          {localError && (
            <div className="rounded-lg border border-red-500/40 bg-red-50 dark:bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300">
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
                className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-12 text-center transition-colors ${
                  dragActive
                    ? 'border-blue-500 bg-blue-50 dark:bg-blue-500/10'
                    : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] hover:border-slate-400 dark:hover:border-slate-500'
                }`}
              >
                <FileUp className="h-9 w-9 text-blue-600 dark:text-blue-400" />
                <p className="mt-3 text-sm font-medium text-slate-900 dark:text-white">
                  Drag &amp; drop an application log file here
                </p>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  Accepted formats: .log, .txt, .csv (JSON-lines, syslog, multi-line stack traces)
                </p>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="mt-4 inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#151e30] px-4 py-2 text-xs font-medium text-slate-800 dark:text-slate-100 transition-colors hover:border-blue-500"
                >
                  <FolderSearch className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                  Browse Files
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".log,.txt,.csv"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) validateAndSelectFile(f);
                  }}
                />
              </div>

              {filePreview && (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-4 space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <FileText className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
                      <div className="min-w-0">
                        <p className="truncate font-mono text-xs font-semibold text-slate-900 dark:text-white">
                          {filePreview.name}
                        </p>
                        <p className="font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-400">
                          {filePreview.ext} · {(filePreview.sizeBytes / 1024).toFixed(1)} KB · ~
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
                      className="rounded p-1 text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>

                  {filePreview.sampleLines.length > 0 && (
                    <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#090d16] p-3 font-mono text-[11px] text-slate-700 dark:text-slate-300 space-y-1 overflow-x-auto">
                      {filePreview.sampleLines.map((line, i) => (
                        <div key={i} className="truncate">
                          <span className="mr-2 text-slate-400 dark:text-slate-600 select-none">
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
                <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <span>Automatic secret redaction &amp; prompt-injection isolation enabled</span>
                </div>
                <button
                  type="button"
                  disabled={!selectedFile || loading}
                  onClick={() => selectedFile && onUploadFile(selectedFile, analysisMode)}
                  className="rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0"
                >
                  {loading ? 'Analyzing Logs...' : 'Start Investigation'}
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Log Source Label
                </label>
                <input
                  type="text"
                  value={pasteFileName}
                  onChange={(e) => setPasteFileName(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
                  placeholder="api-server.log"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Raw Log Output
                </label>
                <textarea
                  rows={10}
                  value={pasteContent}
                  onChange={(e) => setPasteContent(e.target.value)}
                  placeholder="2026-12-21T09:14:20Z ERROR [order-service] ConnectionAcquireTimeoutError..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] p-3 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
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
                  className="rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0"
                >
                  {loading ? 'Analyzing Logs...' : 'Analyze Pasted Logs'}
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Analysis Engine Selection Panel */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-6 space-y-5 shadow-xs dark:shadow-none">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Analysis Engine
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Choose how root cause reasoning is generated after local parsing and pattern clustering.
            </p>
          </div>

          <div className="space-y-3">
            <button
              type="button"
              onClick={() => setAnalysisMode('auto')}
              className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                analysisMode === 'auto'
                  ? 'border-blue-500 bg-blue-50 dark:bg-gradient-to-br dark:from-blue-500/15 dark:to-purple-500/10'
                  : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  Google Gemini AI + ML Correlation
                </span>
                <span className="text-[11px] font-mono text-blue-600 dark:text-blue-400">
                  {geminiConfigured ? 'Ready' : 'Key Required'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Uses Gemini Interactions API to correlate observations, distinguish hypotheses, and generate debugging recommendations.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setAnalysisMode('local')}
              className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                analysisMode === 'local'
                  ? 'border-purple-500 bg-purple-50 dark:bg-purple-500/10'
                  : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  Local Rule-Based Mode
                </span>
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Offline
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Runs deterministic signature rules, TF-IDF clustering, and Z-score anomaly detection without external API calls.
              </p>
            </button>
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-4 text-xs text-slate-600 dark:text-slate-400 space-y-1.5">
            <p className="font-medium text-slate-900 dark:text-slate-200">Pipeline Stages</p>
            <p>1. Format validation &amp; credential scrubbing</p>
            <p>2. Regex / CSV / JSON-lines normalization</p>
            <p>3. TF-IDF clustering &amp; Z-score spike detection</p>
            <p>4. Causality map correlation &amp; RCA</p>
          </div>
        </div>
      </div>

      {/* 6 Sample Scenarios */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-blue-600 dark:text-blue-400" />
          <h3 className="text-base font-semibold text-slate-900 dark:text-white">
            Sample Log Demonstrations
          </h3>
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {samples.map((sample) => (
            <div
              key={sample.id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 transition-colors hover:border-slate-300 dark:hover:border-slate-700 shadow-xs dark:shadow-none"
            >
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-medium text-blue-600 dark:text-blue-400">
                    {sample.category}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                </div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {sample.title}
                </h4>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {sample.description}
                </p>
              </div>
              <div className="mt-4 flex items-center justify-between border-t border-slate-200 dark:border-slate-800/80 pt-3">
                <span className="truncate font-mono text-[11px] text-slate-500 max-w-[170px]">
                  {sample.fileName}
                </span>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => onRunSample(sample.id, analysisMode)}
                  className="inline-flex items-center gap-1 rounded-md bg-slate-900 dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-600 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  Load &amp; Analyze
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
