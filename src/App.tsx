import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BrainCircuit,
  Clock,
  FileSearch,
  FileText,
  History,
  Menu,
  MessageSquare,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  PlusCircle,
  Settings,
  Sun,
  X,
} from 'lucide-react';
import type {
  AnalysisProgressEvent,
  AnalysisStageId,
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  LogLevel,
  ParsedLogEntry,
  SampleLogMeta,
  WorkspaceSettings,
} from './types/logsense';
import {
  AnalysisProgressPanel,
  type PipelineProgressState,
} from './components/AnalysisProgressPanel';
import { AssistantDrawer } from './components/AssistantDrawer';
import { HistoryView } from './components/HistoryView';
import { LogExplorerView } from './components/LogExplorerView';
import { ReportsView } from './components/ReportsView';
import { RootCauseView } from './components/RootCauseView';
import { SettingsView } from './components/SettingsView';
import { TimelineView } from './components/TimelineView';
import { ToastContainer, type ToastItem } from './components/Toast';
import { UploadView } from './components/UploadView';

type NavSection =
  | 'timeline'
  | 'explorer'
  | 'root-cause'
  | 'upload'
  | 'history'
  | 'reports'
  | 'settings';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof Clock }> = [
  { id: 'timeline', label: 'Incident Timeline', icon: Clock },
  { id: 'explorer', label: 'Log Explorer', icon: FileSearch },
  { id: 'root-cause', label: 'Root Cause', icon: BrainCircuit },
  { id: 'upload', label: 'Upload Logs', icon: PlusCircle },
  { id: 'history', label: 'History', icon: History },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const DEFAULT_SETTINGS: WorkspaceSettings = {
  defaultAnalysisMode: 'auto',
  explorerPageSize: 50,
  timestampFormat: 'utc',
  showNormalizedTemplates: true,
  theme: 'dark',
};

function loadSavedSettings(): WorkspaceSettings {
  try {
    const raw = localStorage.getItem('logsense_workspace_settings');
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...(JSON.parse(raw) as Partial<WorkspaceSettings>) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('timeline');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [samples, setSamples] = useState<SampleLogMeta[]>([]);
  const [history, setHistory] = useState<InvestigationListItem[]>([]);
  const [activeInvestigation, setActiveInvestigation] =
    useState<InvestigationRecord | null>(null);

  const [selectedEventLine, setSelectedEventLine] = useState<number | null>(null);
  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);
  const [explorerLevelFilter, setExplorerLevelFilter] = useState<'ALL' | LogLevel>('ALL');

  const [assistantOpen, setAssistantOpen] = useState(false);
  const [assistantDraft, setAssistantDraft] = useState<string | null>(null);

  const [settings, setSettings] = useState<WorkspaceSettings>(loadSavedSettings);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', settings.theme === 'dark');
  }, [settings.theme]);

  // Global shortcut: Ctrl/Cmd + J toggles the AI Assistant drawer
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'j') {
        e.preventDefault();
        setAssistantOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const [analyzing, setAnalyzing] = useState(false);
  const [progress, setProgress] = useState<PipelineProgressState | null>(null);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [chatSending, setChatSending] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback(
    (variant: ToastItem['variant'], title: string, description?: string) => {
      const id = crypto.randomUUID();
      setToasts((prev) => [...prev.slice(-3), { id, variant, title, description }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const updateSettings = (next: WorkspaceSettings) => {
    setSettings(next);
    try {
      localStorage.setItem('logsense_workspace_settings', JSON.stringify(next));
    } catch {
      // Ignore storage quota errors
    }
    pushToast('success', 'Settings saved');
  };

  const resetSettings = () => {
    updateSettings(DEFAULT_SETTINGS);
  };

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
          if (list.length > 0) {
            const detailRes = await fetch(`/api/investigations/${list[0].id}`);
            if (detailRes.ok) {
              const detail = (await detailRes.json()) as {
                investigation: InvestigationRecord;
              };
              setActiveInvestigation(detail.investigation);
              const firstLine = detail.investigation.summary.firstFailure?.lineNumber ?? null;
              setSelectedEventLine(firstLine);
            }
          }
        }
      } catch {
        pushToast('error', 'Connection error', 'Unable to reach the LogSense AI backend server.');
      } finally {
        setBootstrapping(false);
      }
    }
    bootstrap();
  }, [pushToast]);

  const consumeAnalysisStream = async (
    response: Response,
    sourceName: string
  ): Promise<InvestigationRecord> => {
    if (!response.ok) {
      const errJson = (await response.json().catch(() => ({}))) as { error?: string };
      throw new Error(errJson.error ?? 'Log analysis request failed.');
    }

    const contentType = response.headers.get('content-type') ?? '';
    if (!contentType.includes('application/x-ndjson') || !response.body) {
      const data = (await response.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!data.investigation) throw new Error(data.error ?? 'No investigation returned.');
      return data.investigation;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    const completedStages: AnalysisStageId[] = [];
    let currentStage: AnalysisStageId = 'reading';
    let finalInvestigation: InvestigationRecord | null = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';

      for (const line of lines) {
        if (!line.trim()) continue;
        const evt = JSON.parse(line) as AnalysisProgressEvent;
        if (evt.type === 'progress' && evt.stage) {
          if (currentStage !== evt.stage && !completedStages.includes(currentStage)) {
            completedStages.push(currentStage);
          }
          currentStage = evt.stage;
          setProgress({
            activeStage: evt.stage,
            completedStages: [...completedStages],
            detail: evt.detail ?? evt.label ?? 'Processing...',
            percent: evt.percent ?? 15,
            sourceName,
          });
        } else if (evt.type === 'complete' && evt.investigation) {
          finalInvestigation = evt.investigation;
          setProgress({
            activeStage: 'recommendations',
            completedStages: [
              'reading',
              'parsing',
              'patterns',
              'correlating',
              'root-cause',
              'recommendations',
            ],
            detail: 'Investigation complete',
            percent: 100,
            sourceName,
          });
        } else if (evt.type === 'error') {
          throw new Error(evt.error ?? 'Analysis failed.');
        }
      }
    }

    if (!finalInvestigation) {
      throw new Error('Analysis stream terminated before returning an investigation.');
    }
    return finalInvestigation;
  };

  const runStreamingAnalysis = async (
    sourceName: string,
    fetcher: () => Promise<Response>
  ) => {
    setAnalyzing(true);
    setProgress({
      activeStage: 'reading',
      completedStages: [],
      detail: 'Uploading and validating log stream...',
      percent: 8,
      sourceName,
    });

    try {
      const res = await fetcher();
      const record = await consumeAnalysisStream(res, sourceName);
      setActiveInvestigation(record);
      setSelectedEventLine(record.summary.firstFailure?.lineNumber ?? null);
      setHighlightedLine(null);
      setExplorerLevelFilter('ALL');
      setChatError(null);
      setActiveNav('timeline');
      await refreshHistory();
      pushToast(
        'success',
        'Investigation ready',
        `${record.fileName} · ${record.summary.totalEntries} entries analyzed`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Analysis failed.';
      pushToast('error', 'Analysis failed', msg);
    } finally {
      setAnalyzing(false);
      setProgress(null);
    }
  };

  const handleUploadFile = (file: File, mode: 'auto' | 'local') => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('mode', mode);
    void runStreamingAnalysis(file.name, () =>
      fetch('/api/analyze/upload?stream=true', {
        method: 'POST',
        body: formData,
      })
    );
  };

  const handleAnalyzePaste = (
    fileName: string,
    content: string,
    mode: 'auto' | 'local'
  ) => {
    void runStreamingAnalysis(fileName, () =>
      fetch('/api/analyze/paste?stream=true', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileName, content, mode }),
      })
    );
  };

  const handleRunSample = (
    sampleId: string,
    mode: 'auto' | 'local' = settings.defaultAnalysisMode
  ) => {
    const sampleMeta = samples.find((s) => s.id === sampleId);
    const label = sampleMeta?.fileName ?? sampleId;
    setActiveNav('upload');
    void runStreamingAnalysis(label, () =>
      fetch(`/api/analyze/sample/${sampleId}?stream=true`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      })
    );
  };

  const handleReanalyze = async (mode: 'auto' | 'local') => {
    if (!activeInvestigation) return;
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
      pushToast(
        'success',
        'Root cause updated',
        data.investigation.rootCauseReport.mode === 'gemini'
          ? 'Re-analyzed with Google Gemini'
          : 'Re-analyzed with Local Rule Engine'
      );
    } catch (err) {
      pushToast('error', 'Re-analysis failed', err instanceof Error ? err.message : undefined);
    } finally {
      setReanalyzing(false);
    }
  };

  const handleUpdateStatus = async (status: InvestigationStatus) => {
    if (!activeInvestigation) return;
    try {
      const res = await fetch(`/api/investigations/${activeInvestigation.id}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status }),
      });
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Could not update status.');
      }
      setActiveInvestigation(data.investigation);
      await refreshHistory();
      pushToast('info', `Investigation marked as ${status}`);
    } catch (err) {
      pushToast('error', 'Status update failed', err instanceof Error ? err.message : undefined);
    }
  };

  const handleOpenInvestigation = async (id: string) => {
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
      setSelectedEventLine(data.investigation.summary.firstFailure?.lineNumber ?? null);
      setHighlightedLine(null);
      setExplorerLevelFilter('ALL');
      setChatError(null);
      setActiveNav('timeline');
      pushToast('info', 'Investigation loaded', data.investigation.fileName);
    } catch (err) {
      pushToast('error', 'Load failed', err instanceof Error ? err.message : undefined);
    }
  };

  const handleDeleteInvestigation = async (id: string) => {
    try {
      const res = await fetch(`/api/investigations/${id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Could not delete investigation.');
      if (activeInvestigation?.id === id) {
        setActiveInvestigation(null);
        setSelectedEventLine(null);
      }
      await refreshHistory();
      pushToast('info', 'Investigation deleted');
    } catch (err) {
      pushToast('error', 'Delete failed', err instanceof Error ? err.message : undefined);
    }
  };

  const handleSendQuestion = async (question: string) => {
    if (!activeInvestigation) return;
    setChatError(null);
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
      const msg = err instanceof Error ? err.message : 'Assistant request failed.';
      setChatError(msg);
      pushToast('error', 'AI Assistant error', msg);
    } finally {
      setChatSending(false);
    }
  };

  // Opens the event context side panel on the Incident Timeline without discarding active view context
  const handleInspectLineInTimeline = (lineNumber: number) => {
    setSelectedEventLine(lineNumber);
    setActiveNav('timeline');
  };

  const handleOpenExplorerAtLine = (lineNumber: number) => {
    setExplorerLevelFilter('ALL');
    setHighlightedLine(lineNumber);
    setActiveNav('explorer');
  };

  const handleOpenExplorerWithLevel = (level: 'ALL' | LogLevel) => {
    setHighlightedLine(null);
    setExplorerLevelFilter(level);
    setActiveNav('explorer');
  };

  const handleAskAiAboutEvent = (entry: ParsedLogEntry) => {
    setAssistantDraft(
      `What caused line ${entry.lineNumber} (${entry.level} in ${entry.service}): "${entry.message.slice(0, 120)}"?`
    );
    setAssistantOpen(true);
  };

  const navLabel = NAV_ITEMS.find((n) => n.id === activeNav)?.label ?? 'Incident Timeline';

  return (
    <div className="min-h-screen bg-[#f6f7f9] dark:bg-[#0f1115] text-neutral-900 dark:text-neutral-100 flex">
      {/* Skip to main content for keyboard navigation */}
      <a
        href="#workspace-main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[60] focus:rounded-md focus:bg-blue-600 focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-white"
      >
        Skip to workspace content
      </a>

      {/* Persistent Collapsible Sidebar */}
      <aside
        aria-label="Workspace navigation"
        className={`hidden lg:flex shrink-0 flex-col border-r border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] transition-[width] duration-200 ${
          sidebarCollapsed ? 'w-[64px]' : 'w-60'
        }`}
      >
        <div className="flex items-center justify-between border-b border-neutral-200 dark:border-[#262b36] px-3.5 py-3.5">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-blue-600 text-white">
              <Activity className="h-4 w-4" />
            </div>
            {!sidebarCollapsed && (
              <span className="font-display text-sm font-bold tracking-tight text-neutral-900 dark:text-white whitespace-nowrap">
                LogSense AI
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="rounded p-1 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#222732] hover:text-neutral-900 dark:hover:text-white shrink-0"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 px-2 py-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                title={sidebarCollapsed ? item.label : undefined}
                onClick={() => setActiveNav(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                  sidebarCollapsed ? 'justify-center px-2' : ''
                } ${
                  active
                    ? 'bg-blue-500/12 text-blue-700 dark:text-blue-400'
                    : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-[#1b1f27] hover:text-neutral-900 dark:hover:text-neutral-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!sidebarCollapsed && <span>{item.label}</span>}
              </button>
            );
          })}

          <div className="my-2 border-t border-neutral-200 dark:border-[#222732]" />

          <button
            type="button"
            title={sidebarCollapsed ? 'AI Assistant (Ctrl+J)' : undefined}
            onClick={() => setAssistantOpen(true)}
            className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium text-neutral-700 dark:text-neutral-300 transition-colors hover:bg-neutral-100 dark:hover:bg-[#1b1f27] hover:text-neutral-900 dark:hover:text-white whitespace-nowrap ${
              sidebarCollapsed ? 'justify-center px-2' : 'justify-between'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <MessageSquare className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
              {!sidebarCollapsed && <span>AI Assistant</span>}
            </span>
            {!sidebarCollapsed && (
              <kbd className="font-mono text-[10px] text-neutral-400 dark:text-neutral-500">
                ⌘J
              </kbd>
            )}
          </button>
        </nav>

        {/* Active Investigation & Theme Footer */}
        <div className="border-t border-neutral-200 dark:border-[#262b36] p-3 space-y-2.5">
          {!sidebarCollapsed &&
            (activeInvestigation ? (
              <div className="rounded-md bg-neutral-50 dark:bg-[#0f1115] border border-neutral-200 dark:border-[#222732] px-3 py-2 space-y-0.5">
                <div className="flex items-center justify-between text-[11px] text-neutral-500 dark:text-neutral-400">
                  <span>Active case</span>
                  <span className="capitalize font-medium text-neutral-800 dark:text-neutral-200">
                    {activeInvestigation.status}
                  </span>
                </div>
                <p className="truncate font-mono text-xs text-neutral-900 dark:text-neutral-100">
                  {activeInvestigation.fileName}
                </p>
                <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-neutral-400">
                  {activeInvestigation.summary.severityCounts.ERROR} err ·{' '}
                  {activeInvestigation.summary.severityCounts.CRITICAL +
                    activeInvestigation.summary.severityCounts.FATAL}{' '}
                  crit
                </p>
              </div>
            ) : (
              <p className="px-1 text-[11px] text-neutral-500">No active investigation.</p>
            ))}

          <button
            type="button"
            onClick={() =>
              updateSettings({
                ...settings,
                theme: settings.theme === 'dark' ? 'light' : 'dark',
              })
            }
            aria-label="Toggle color theme"
            title={settings.theme === 'dark' ? 'Switch to light mode' : 'Switch to charcoal dark'}
            className={`flex w-full items-center gap-2 rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] px-2.5 py-1.5 text-xs font-medium text-neutral-700 dark:text-neutral-300 hover:border-neutral-400 dark:hover:border-[#3b4252] transition-colors ${
              sidebarCollapsed ? 'justify-center px-2' : ''
            }`}
          >
            {settings.theme === 'dark' ? (
              <Sun className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            ) : (
              <Moon className="h-3.5 w-3.5 shrink-0 text-blue-600" />
            )}
            {!sidebarCollapsed && (
              <span>{settings.theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
            )}
          </button>
        </div>
      </aside>

      {/* Mobile Drawer Navigation */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <button
            type="button"
            aria-label="Close navigation menu"
            className="fixed inset-0 bg-black/55"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920]">
            <div className="flex items-center justify-between border-b border-neutral-200 dark:border-[#262b36] px-4 py-3.5">
              <span className="font-display text-sm font-bold text-neutral-900 dark:text-white">
                LogSense AI
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="rounded p-1 text-neutral-500 hover:text-neutral-900 dark:hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="flex-1 space-y-0.5 px-2 py-3">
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
                    className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                      active
                        ? 'bg-blue-500/12 text-blue-700 dark:text-blue-400'
                        : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-[#1b1f27]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="border-t border-neutral-200 dark:border-[#262b36] p-3">
              <button
                type="button"
                onClick={() =>
                  updateSettings({
                    ...settings,
                    theme: settings.theme === 'dark' ? 'light' : 'dark',
                  })
                }
                className="flex w-full items-center gap-2 rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] px-3 py-2 text-xs font-medium text-neutral-700 dark:text-neutral-300"
              >
                {settings.theme === 'dark' ? (
                  <Sun className="h-3.5 w-3.5 text-amber-400" />
                ) : (
                  <Moon className="h-3.5 w-3.5 text-blue-600" />
                )}
                <span>{settings.theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Clean Workspace Top Header */}
        <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-neutral-200 dark:border-[#262b36] bg-white/95 dark:bg-[#0f1115]/95 px-4 sm:px-6 py-3 backdrop-blur-xs">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1b1f27] hover:text-neutral-900 dark:hover:text-white lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="font-medium text-neutral-800 dark:text-neutral-200 whitespace-nowrap">
                {navLabel}
              </span>
              {activeInvestigation && (
                <>
                  <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                    /
                  </span>
                  <span className="font-mono text-xs text-neutral-600 dark:text-neutral-400 truncate">
                    {activeInvestigation.fileName}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setAssistantOpen(true)}
              aria-label="Open AI Assistant drawer"
              className="inline-flex items-center gap-1.5 rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#161920] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            >
              <MessageSquare className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
              Ask AI
            </button>
            <button
              type="button"
              onClick={() => setActiveNav('upload')}
              className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              Upload logs
            </button>
          </div>
        </header>

        <main
          id="workspace-main"
          className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6 space-y-5"
        >
          {analyzing && progress && activeNav !== 'upload' && (
            <AnalysisProgressPanel progress={progress} />
          )}

          {activeNav === 'timeline' && (
            <TimelineView
              investigation={activeInvestigation}
              history={history}
              samples={samples}
              loading={analyzing}
              bootstrapping={bootstrapping}
              settings={settings}
              selectedEventLine={selectedEventLine}
              onSelectEventLine={setSelectedEventLine}
              onOpenExplorerWithLevel={handleOpenExplorerWithLevel}
              onOpenExplorerAtLine={handleOpenExplorerAtLine}
              onOpenInvestigation={handleOpenInvestigation}
              onUpdateStatus={handleUpdateStatus}
              onRunSample={(id) => handleRunSample(id)}
              onNavigate={(tab) => setActiveNav(tab as NavSection)}
              onAskAiAboutEvent={handleAskAiAboutEvent}
            />
          )}

          {activeNav === 'explorer' && (
            <LogExplorerView
              investigation={activeInvestigation}
              highlightedLine={highlightedLine}
              initialLevelFilter={explorerLevelFilter}
              settings={settings}
              onClearHighlight={() => setHighlightedLine(null)}
              onNavigateUpload={() => setActiveNav('upload')}
              onAskAiAboutEvent={handleAskAiAboutEvent}
            />
          )}

          {activeNav === 'root-cause' && (
            <RootCauseView
              investigation={activeInvestigation}
              geminiConfigured={geminiConfigured}
              reanalyzing={reanalyzing}
              onReanalyze={handleReanalyze}
              onUpdateStatus={handleUpdateStatus}
              onInspectLine={handleInspectLineInTimeline}
              onNavigateUpload={() => setActiveNav('upload')}
            />
          )}

          {activeNav === 'upload' && (
            <UploadView
              samples={samples}
              geminiConfigured={geminiConfigured}
              defaultMode={settings.defaultAnalysisMode}
              loading={analyzing}
              progress={progress}
              onUploadFile={handleUploadFile}
              onAnalyzePaste={handleAnalyzePaste}
              onRunSample={handleRunSample}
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

          {activeNav === 'settings' && (
            <SettingsView
              settings={settings}
              geminiConfigured={geminiConfigured}
              savedCount={history.length}
              onUpdateSettings={updateSettings}
              onResetSettings={resetSettings}
            />
          )}
        </main>
      </div>

      {/* Persistent Slide-Over AI Assistant Drawer */}
      <AssistantDrawer
        open={assistantOpen}
        investigation={activeInvestigation}
        sending={chatSending}
        chatError={chatError}
        draftPrompt={assistantDraft}
        onClearDraft={() => setAssistantDraft(null)}
        onClose={() => setAssistantOpen(false)}
        onSendQuestion={handleSendQuestion}
        onInspectLine={handleInspectLineInTimeline}
        onNavigateUpload={() => setActiveNav('upload')}
      />

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
