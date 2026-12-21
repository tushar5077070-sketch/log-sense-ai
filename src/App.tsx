import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertCircle,
  BrainCircuit,
  Download,
  FileSearch,
  FileText,
  History,
  LayoutDashboard,
  Menu,
  MessageSquareCode,
  Upload,
  X,
} from 'lucide-react';
import type {
  InvestigationListItem,
  InvestigationRecord,
  SampleLogMeta,
} from './types/logsense';
import { AssistantView } from './components/AssistantView';
import { HistoryView } from './components/HistoryView';
import { LogExplorerView } from './components/LogExplorerView';
import { OverviewView } from './components/OverviewView';
import { ReportsView } from './components/ReportsView';
import { RootCauseView } from './components/RootCauseView';
import { UploadView } from './components/UploadView';

type NavSection =
  | 'overview'
  | 'upload'
  | 'explorer'
  | 'root-cause'
  | 'assistant'
  | 'history'
  | 'reports';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'upload', label: 'Upload Logs', icon: Upload },
  { id: 'explorer', label: 'Log Explorer', icon: FileSearch },
  { id: 'root-cause', label: 'Root Cause Analysis', icon: BrainCircuit },
  { id: 'assistant', label: 'AI Assistant', icon: MessageSquareCode },
  { id: 'history', label: 'Investigation History', icon: History },
  { id: 'reports', label: 'Reports', icon: FileText },
];

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [samples, setSamples] = useState<SampleLogMeta[]>([]);
  const [history, setHistory] = useState<InvestigationListItem[]>([]);
  const [activeInvestigation, setActiveInvestigation] =
    useState<InvestigationRecord | null>(null);
  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);

  const [analyzing, setAnalyzing] = useState(false);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [chatSending, setChatSending] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const refreshHistory = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations');
      if (!res.ok) return;
      const data = (await res.json()) as { investigations: InvestigationListItem[] };
      setHistory(data.investigations ?? []);
    } catch {
      // Ignore silent background refresh errors
    }
  }, []);

  useEffect(() => {
    async function bootstrap() {
      try {
        const [healthRes, samplesRes, historyRes] = await Promise.all([
          fetch('/api/health'),
          fetch('/api/samples'),
          fetch('/api/investigations'),
        ]);
        if (healthRes.ok) {
          const h = (await healthRes.json()) as { geminiConfigured: boolean };
          setGeminiConfigured(Boolean(h.geminiConfigured));
        }
        if (samplesRes.ok) {
          const s = (await samplesRes.json()) as { samples: SampleLogMeta[] };
          setSamples(s.samples ?? []);
        }
        if (historyRes.ok) {
          const hist = (await historyRes.json()) as {
            investigations: InvestigationListItem[];
          };
          const list = hist.investigations ?? [];
          setHistory(list);
          // Reopen the latest investigation automatically if one exists
          if (list.length > 0) {
            const detailRes = await fetch(`/api/investigations/${list[0].id}`);
            if (detailRes.ok) {
              const detail = (await detailRes.json()) as {
                investigation: InvestigationRecord;
              };
              setActiveInvestigation(detail.investigation);
            }
          }
        }
      } catch {
        setErrorBanner('Unable to reach the LogSense AI backend server.');
      }
    }
    bootstrap();
  }, []);

  const handleUploadFile = async (file: File, mode: 'auto' | 'local') => {
    setErrorBanner(null);
    setAnalyzing(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('mode', mode);
      const res = await fetch('/api/analyze/upload', {
        method: 'POST',
        body: formData,
      });
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Failed to analyze uploaded log file.');
      }
      setActiveInvestigation(data.investigation);
      setHighlightedLine(null);
      setActiveNav('root-cause');
      await refreshHistory();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Upload analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAnalyzePaste = async (
    fileName: string,
    content: string,
    mode: 'auto' | 'local'
  ) => {
    setErrorBanner(null);
    setAnalyzing(true);
    try {
      const res = await fetch('/api/analyze/paste', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileName, content, mode }),
      });
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Failed to analyze pasted logs.');
      }
      setActiveInvestigation(data.investigation);
      setHighlightedLine(null);
      setActiveNav('root-cause');
      await refreshHistory();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Paste analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleRunSample = async (sampleId: string, mode: 'auto' | 'local' = 'auto') => {
    setErrorBanner(null);
    setAnalyzing(true);
    try {
      const res = await fetch(`/api/analyze/sample/${sampleId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Failed to run sample scenario.');
      }
      setActiveInvestigation(data.investigation);
      setHighlightedLine(null);
      setActiveNav('overview');
      await refreshHistory();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Sample analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleReanalyze = async (mode: 'auto' | 'local') => {
    if (!activeInvestigation) return;
    setErrorBanner(null);
    setReanalyzing(true);
    try {
      const res = await fetch(`/api/investigations/${activeInvestigation.id}/reanalyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Re-analysis failed.');
      }
      setActiveInvestigation(data.investigation);
      await refreshHistory();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Re-analysis failed.');
    } finally {
      setReanalyzing(false);
    }
  };

  const handleOpenInvestigation = async (id: string) => {
    setErrorBanner(null);
    try {
      const res = await fetch(`/api/investigations/${id}`);
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Could not load investigation.');
      }
      setActiveInvestigation(data.investigation);
      setHighlightedLine(null);
      setActiveNav('overview');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to open investigation.');
    }
  };

  const handleDeleteInvestigation = async (id: string) => {
    setErrorBanner(null);
    try {
      const res = await fetch(`/api/investigations/${id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Could not delete investigation.');
      if (activeInvestigation?.id === id) {
        setActiveInvestigation(null);
      }
      await refreshHistory();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Delete failed.');
    }
  };

  const handleSendQuestion = async (question: string) => {
    if (!activeInvestigation) return;
    setErrorBanner(null);
    setChatSending(true);
    try {
      const res = await fetch(`/api/investigations/${activeInvestigation.id}/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question }),
      });
      const data = (await res.json()) as {
        messages?: InvestigationRecord['chatMessages'];
        error?: string;
      };
      if (!res.ok || !data.messages) {
        throw new Error(data.error ?? 'Failed to answer question.');
      }
      setActiveInvestigation((prev) =>
        prev ? { ...prev, chatMessages: data.messages ?? prev.chatMessages } : prev
      );
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Assistant request failed.');
    } finally {
      setChatSending(false);
    }
  };

  const handleInspectLine = (lineNumber: number) => {
    setHighlightedLine(lineNumber);
    setActiveNav('explorer');
  };

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex w-64 shrink-0 flex-col border-r border-slate-800/90 bg-[#0b101b]">
        <div className="border-b border-slate-800/90 px-5 py-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600 text-white">
              <Activity className="h-4 w-4" />
            </div>
            <div>
              <span className="block font-display text-base font-bold tracking-tight text-white">
                LogSense AI
              </span>
              <span className="block text-[11px] text-slate-400">
                Root Cause Assistant
              </span>
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveNav(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30'
                    : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-100 border border-transparent'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/90 px-5 py-4 text-xs text-slate-400 space-y-1">
          <p className="font-medium text-slate-300">
            {geminiConfigured ? 'Gemini API Connected' : 'Local Rule Engine Ready'}
          </p>
          <p className="text-[11px] text-slate-500">
            Don&apos;t just detect errors. Understand why they happen.
          </p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0b101b]">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <span className="font-display text-base font-bold text-white">LogSense AI</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="text-slate-400 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 px-3 py-4">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveNav(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                      active
                        ? 'bg-blue-600/15 text-blue-400'
                        : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Workspace */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Header */}
        <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-slate-800/90 bg-[#090d16]/95 px-6 py-3.5 backdrop-blur-xs">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="font-medium text-slate-400 whitespace-nowrap">
                {NAV_ITEMS.find((n) => n.id === activeNav)?.label}
              </span>
              {activeInvestigation && (
                <>
                  <span className="text-slate-600">/</span>
                  <span className="font-mono text-xs text-slate-200 truncate">
                    {activeInvestigation.fileName}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {activeInvestigation && (
              <a
                href={`/api/investigations/${activeInvestigation.id}/report.pdf`}
                download
                className="hidden sm:inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0f1624] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                Export PDF
              </a>
            )}
            <button
              type="button"
              onClick={() => setActiveNav('upload')}
              className="rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              Upload Logs
            </button>
          </div>
        </header>

        {/* Main Content Viewport */}
        <main className="mx-auto w-full max-w-[1320px] flex-1 p-6 space-y-6">
          {errorBanner && (
            <div className="flex items-center justify-between gap-4 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-200">
              <div className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-red-400" />
                <span>{errorBanner}</span>
              </div>
              <button
                type="button"
                onClick={() => setErrorBanner(null)}
                className="text-red-300 hover:text-white whitespace-nowrap shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {analyzing && (
            <div className="rounded-xl border border-blue-500/30 bg-blue-500/10 px-4 py-3 text-xs text-blue-200">
              Parsing log entries, clustering error patterns, and running root cause analysis...
            </div>
          )}

          {activeNav === 'overview' && (
            <OverviewView
              investigation={activeInvestigation}
              history={history}
              samples={samples}
              loading={analyzing}
              onNavigate={(tab) => setActiveNav(tab as NavSection)}
              onOpenInvestigation={handleOpenInvestigation}
              onRunSample={(id) => handleRunSample(id)}
            />
          )}

          {activeNav === 'upload' && (
            <UploadView
              samples={samples}
              geminiConfigured={geminiConfigured}
              loading={analyzing}
              onUploadFile={handleUploadFile}
              onAnalyzePaste={handleAnalyzePaste}
              onRunSample={handleRunSample}
            />
          )}

          {activeNav === 'explorer' && (
            <LogExplorerView
              investigation={activeInvestigation}
              highlightedLine={highlightedLine}
              onClearHighlight={() => setHighlightedLine(null)}
              onNavigateUpload={() => setActiveNav('upload')}
            />
          )}

          {activeNav === 'root-cause' && (
            <RootCauseView
              investigation={activeInvestigation}
              geminiConfigured={geminiConfigured}
              reanalyzing={reanalyzing}
              onReanalyze={handleReanalyze}
              onInspectLine={handleInspectLine}
              onNavigateUpload={() => setActiveNav('upload')}
            />
          )}

          {activeNav === 'assistant' && (
            <AssistantView
              investigation={activeInvestigation}
              sending={chatSending}
              onSendQuestion={handleSendQuestion}
              onInspectLine={handleInspectLine}
              onNavigateUpload={() => setActiveNav('upload')}
            />
          )}

          {activeNav === 'history' && (
            <HistoryView
              history={history}
              activeId={activeInvestigation?.id ?? null}
              onOpen={handleOpenInvestigation}
              onDelete={handleDeleteInvestigation}
              onNavigateUpload={() => setActiveNav('upload')}
            />
          )}

          {activeNav === 'reports' && (
            <ReportsView
              investigation={activeInvestigation}
              onNavigateUpload={() => setActiveNav('upload')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
