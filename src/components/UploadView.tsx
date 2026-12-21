import { useRef, useState, type DragEvent } from 'react';
import { ArrowUpRight, FileUp, ShieldCheck, Terminal } from 'lucide-react';
import type { SampleLogMeta } from '../types/logsense';

interface UploadViewProps {
  samples: SampleLogMeta[];
  geminiConfigured: boolean;
  loading: boolean;
  onUploadFile: (file: File, mode: 'auto' | 'local') => void;
  onAnalyzePaste: (fileName: string, content: string, mode: 'auto' | 'local') => void;
  onRunSample: (sampleId: string, mode: 'auto' | 'local') => void;
}

export function UploadView({
  samples,
  geminiConfigured,
  loading,
  onUploadFile,
  onAnalyzePaste,
  onRunSample,
}: UploadViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [inputTab, setInputTab] = useState<'file' | 'paste'>('file');
  const [analysisMode, setAnalysisMode] = useState<'auto' | 'local'>(
    geminiConfigured ? 'auto' : 'local'
  );
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [pasteFileName, setPasteFileName] = useState('service-incident.log');
  const [pasteContent, setPasteContent] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const validateAndSelectFile = (file: File) => {
    setLocalError(null);
    const ext = file.name.toLowerCase().split('.').pop() ?? '';
    if (!['log', 'txt', 'csv'].includes(ext)) {
      setLocalError('Unsupported format. Please select a .log, .txt, or .csv file.');
      return;
    }
    if (file.size === 0) {
      setLocalError('The selected file is empty.');
      return;
    }
    if (file.size > 15 * 1024 * 1024) {
      setLocalError('File exceeds the 15 MB maximum upload limit.');
      return;
    }
    setSelectedFile(file);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) validateAndSelectFile(file);
  };

  return (
    <div className="space-y-8">
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-[#0f1624] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-white">Ingest Application Logs</h2>
              <p className="text-xs text-slate-400">
                Supports <span className="font-mono text-slate-300">.log</span>,{' '}
                <span className="font-mono text-slate-300">.txt</span>, and{' '}
                <span className="font-mono text-slate-300">.csv</span> up to 15 MB. Credentials and tokens are scrubbed before analysis.
              </p>
            </div>

            <div className="flex items-center gap-1 rounded-lg bg-[#090d16] p-1 border border-slate-800">
              <button
                type="button"
                onClick={() => setInputTab('file')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  inputTab === 'file'
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                File Upload
              </button>
              <button
                type="button"
                onClick={() => setInputTab('paste')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  inputTab === 'paste'
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Paste Raw Logs
              </button>
            </div>
          </div>

          {localError && (
            <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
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
                onClick={() => fileInputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') fileInputRef.current?.click();
                }}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-12 text-center transition-colors ${
                  dragActive
                    ? 'border-blue-500 bg-blue-500/10'
                    : 'border-slate-700 bg-[#0b111d] hover:border-slate-500'
                }`}
              >
                <FileUp className="h-8 w-8 text-blue-400" />
                <p className="mt-3 text-sm font-medium text-white">
                  {selectedFile
                    ? selectedFile.name
                    : 'Drag & drop an application log file, or click to browse'}
                </p>
                <p className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
                  {selectedFile
                    ? `${(selectedFile.size / 1024).toFixed(1)} KB ready for analysis`
                    : 'Accepted: .log, .txt, .csv (JSON lines, syslog, stack traces supported)'}
                </p>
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

              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-2 text-xs text-slate-400">
                  <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
                  <span>Automatic secret redaction &amp; prompt-injection isolation enabled</span>
                </div>
                <button
                  type="button"
                  disabled={!selectedFile || loading}
                  onClick={() => selectedFile && onUploadFile(selectedFile, analysisMode)}
                  className="rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0"
                >
                  {loading ? 'Analyzing Logs...' : 'Run LogSense Analysis'}
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Log Source Label
                </label>
                <input
                  type="text"
                  value={pasteFileName}
                  onChange={(e) => setPasteFileName(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                  placeholder="api-server.log"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Raw Log Output
                </label>
                <textarea
                  rows={10}
                  value={pasteContent}
                  onChange={(e) => setPasteContent(e.target.value)}
                  placeholder="2026-12-21T09:14:20Z ERROR [order-service] ConnectionAcquireTimeoutError..."
                  className="w-full rounded-lg border border-slate-700 bg-[#0b111d] p-3 font-mono text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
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
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-6 space-y-5">
          <div>
            <h3 className="text-sm font-semibold text-white">Analysis Engine</h3>
            <p className="mt-1 text-xs text-slate-400">
              Choose how root cause reasoning is generated after local parsing and pattern clustering.
            </p>
          </div>

          <div className="space-y-3">
            <button
              type="button"
              onClick={() => setAnalysisMode('auto')}
              className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                analysisMode === 'auto'
                  ? 'border-blue-500 bg-blue-500/10'
                  : 'border-slate-800 bg-[#0b111d] hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-white">
                  Google Gemini AI + ML Correlation
                </span>
                <span className="text-[11px] font-mono text-blue-400">
                  {geminiConfigured ? 'Ready' : 'Key Required'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Uses Gemini Interactions API to correlate observations, distinguish hypotheses, and generate debugging recommendations.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setAnalysisMode('local')}
              className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                analysisMode === 'local'
                  ? 'border-purple-500 bg-purple-500/10'
                  : 'border-slate-800 bg-[#0b111d] hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-white">
                  Local Rule-Based Mode
                </span>
                <span className="text-[11px] font-mono text-slate-400">Offline</span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Runs deterministic signature rules, TF-IDF clustering, and Z-score anomaly detection without external API calls.
              </p>
            </button>
          </div>

          <div className="border-t border-slate-800 pt-4 text-xs text-slate-400 space-y-1.5">
            <p className="font-medium text-slate-200">Pipeline Stages</p>
            <p>1. Format validation &amp; credential scrubbing</p>
            <p>2. Regex / CSV / JSON-lines normalization</p>
            <p>3. TF-IDF clustering &amp; Z-score spike detection</p>
            <p>4. Pre-failure chain correlation &amp; RCA</p>
          </div>
        </div>
      </div>

      {/* 6 Sample Scenarios */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-blue-400" />
          <h3 className="text-base font-semibold text-white">
            Test with Built-In Realistic Incident Logs
          </h3>
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {samples.map((sample) => (
            <div
              key={sample.id}
              className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#0f1624] p-5"
            >
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-xs text-slate-400">
                  <span className="font-medium text-blue-400">{sample.category}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                </div>
                <h4 className="text-sm font-semibold text-white">{sample.title}</h4>
                <p className="text-xs leading-relaxed text-slate-400">{sample.description}</p>
              </div>
              <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3">
                <span className="truncate font-mono text-[11px] text-slate-500 max-w-[170px]">
                  {sample.fileName}
                </span>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => onRunSample(sample.id, analysisMode)}
                  className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition-colors hover:bg-blue-600 disabled:opacity-50 whitespace-nowrap shrink-0"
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
