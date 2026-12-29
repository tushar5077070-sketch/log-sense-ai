import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  BrainCircuit,
  Clock,
  FileSearch,
  History,
  Keyboard,
  LayoutDashboard,
  Menu,
  MessageSquare,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Server,
  Settings,
  Sun,
  Upload,
  X,
} from 'lucide-react';
import type {
  AnalysisJobPublic,
  AnalysisProgressEvent,
  AnalysisStageId,
  HistoricalAnalytics,
  IncidentCategory,
  IncidentComparison,
  IntegrationsOverviewResponse,
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  LogLevel,
  MatchVerdict,
  ParsedLogEntry,
  SampleLogMeta,
  TimeSeriesBucket,
  WorkspaceSettings,
} from './types/logsense';
import {
  AnalysisProgressPanel,
  type PipelineProgressState,
} from './components/AnalysisProgressPanel';
import { AssistantDrawer } from './components/AssistantDrawer';
import { HistoricalMatchCompareModal } from './components/HistoricalMatchCompareModal';
import { HistoryView, type HistoryStatusFilter } from './components/HistoryView';
import { LogExplorerView } from './components/LogExplorerView';
import { OverviewView } from './components/OverviewView';
import { RootCauseView } from './components/RootCauseView';
import { ServiceHealthView } from './components/ServiceHealthView';
import { SettingsView } from './components/SettingsView';
import { ShortcutsModal } from './components/ShortcutsModal';
import { TimelineView } from './components/TimelineView';
import { ToastContainer, type ToastItem } from './components/Toast';
import { UploadView } from './components/UploadView';
import { STATUS_META } from './components/ui/DesignSystem';

type NavSection =
  | 'overview'
  | 'explorer'
  | 'ai-investigation'
  | 'incidents'
  | 'services'
  | 'history'
  | 'settings'
  | 'upload';

const PRIMARY_NAV_ITEMS: Array<{
  id: Exclude<NavSection, 'upload'>;
  label: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'explorer', label: 'Log Explorer', icon: FileSearch },
  { id: 'ai-investigation', label: 'AI Investigation', icon: BrainCircuit },
  { id: 'incidents', label: 'Incidents', icon: Clock },
  { id: 'services', label: 'Service Health', icon: Server },
  { id: 'history', label: 'Analysis History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const VALID_NAV_IDS = new Set<NavSection>([
  'overview',
  'explorer',
  'ai-investigation',
  'incidents',
  'services',
  'history',
  'settings',
  'upload',
]);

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

function readInitialQuery(): {
  view: NavSection;
  id: string | null;
  line: number | null;
} {
  try {
    const params = new URLSearchParams(window.location.search);
    const rawView = params.get('view') as NavSection | null;
    const view: NavSection = rawView && VALID_NAV_IDS.has(rawView) ? rawView : 'overview';
    const id = params.get('id');
    const rawLine = params.get('line');
    const parsedLine = rawLine ? Number.parseInt(rawLine, 10) : NaN;
    return {
      view,
      id: id && id.trim() ? id.trim() : null,
      line: Number.isFinite(parsedLine) && parsedLine > 0 ? parsedLine : null,
    };
  } catch {
    return { view: 'overview', id: null, line: null };
  }
}

export default function App() {
  const initialQuery = readInitialQuery();
  const [activeNav, setActiveNav] = useState<NavSection>(initialQuery.view);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [samples, setSamples] = useState<SampleLogMeta[]>([]);
  const [history, setHistory] = useState<InvestigationListItem[]>([]);
  const [activeInvestigation, setActiveInvestigation] =
    useState<InvestigationRecord | null>(null);

  const [selectedEventLine, setSelectedEventLine] = useState<number | null>(
    initialQuery.line
  );
  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);
  const [explorerLevelFilter, setExplorerLevelFilter] = useState<'ALL' | LogLevel>('ALL');
  const [explorerServiceFilter, setExplorerServiceFilter] = useState<string>('ALL');
  const [explorerViewMode, setExplorerViewMode] = useState<'flat' | 'grouped'>('flat');
  const [historyStatusFilter, setHistoryStatusFilter] = useState<HistoryStatusFilter>('all');
  const [pendingTimelineBucket, setPendingTimelineBucket] =
    useState<TimeSeriesBucket | null>(null);

  const [assistantOpen, setAssistantOpen] = useState(false);
  const [assistantDraft, setAssistantDraft] = useState<string | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  const [settings, setSettings] = useState<WorkspaceSettings>(loadSavedSettings);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', settings.theme === 'dark');
  }, [settings.theme]);

  // Keep lightweight URL query params synchronized for shareable deep links
  useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      params.set('view', activeNav);
      if (activeInvestigation?.id) {
        params.set('id', activeInvestigation.id);
      } else {
        params.delete('id');
      }
      if (activeNav === 'incidents' && selectedEventLine !== null) {
        params.set('line', String(selectedEventLine));
      } else {
        params.delete('line');
      }
      const nextUrl = `${window.location.pathname}?${params.toString()}`;
      window.history.replaceState(null, '', nextUrl);
    } catch {
      // Ignore history API errors inside restricted frames
    }
  }, [activeNav, activeInvestigation?.id, selectedEventLine]);

  // Global shortcuts: Ctrl/Cmd + J (AI drawer), / (focus search), ? (shortcuts help)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'j') {
        e.preventDefault();
        setShortcutsOpen(false);
        setAssistantOpen((open) => !open);
        return;
      }

      const target = e.target as HTMLElement | null;
      const isTyping =
        target?.tagName === 'INPUT' ||
        target?.tagName === 'TEXTAREA' ||
        target?.tagName === 'SELECT' ||
        target?.isContentEditable;
      if (isTyping || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === '?') {
        e.preventDefault();
        setShortcutsOpen((open) => !open);
      } else if (e.key === '/') {
        const searchEl = document.querySelector<HTMLInputElement>(
          '[data-search-input="true"]'
        );
        if (searchEl) {
          e.preventDefault();
          searchEl.focus();
          searchEl.select();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close mobile navigation drawer on Escape
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const [analyzing, setAnalyzing] = useState(false);
  const [progress, setProgress] = useState<PipelineProgressState | null>(null);
  const activeJobIdRef = useRef<string | null>(null);
  const pollCancelledRef = useRef(false);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [chatSending, setChatSending] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [savingKnowledge, setSavingKnowledge] = useState(false);
  const [analytics, setAnalytics] = useState<HistoricalAnalytics | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const [compareOpen, setCompareOpen] = useState(false);
  const [comparison, setComparison] = useState<IncidentComparison | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [savingVerdict, setSavingVerdict] = useState(false);
  const [slackReady, setSlackReady] = useState(false);
  const [githubIssueReady, setGithubIssueReady] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const applyIntegrationsOverview = useCallback((overview: IntegrationsOverviewResponse) => {
    const slack = overview.integrations.find((i) => i.provider.id === 'slack');
    const github = overview.integrations.find((i) => i.provider.id === 'github');
    setSlackReady(
      Boolean(
        slack &&
          slack.enabled &&
          slack.status === 'connected' &&
          slack.permissions.sendIncidentAlerts !== false
      )
    );
    setGithubIssueReady(
      Boolean(
        github &&
          github.enabled &&
          github.status === 'connected' &&
          github.permissions.createIssues === true
      )
    );
  }, []);

  const pushToast = useCallback(
    (variant: ToastItem['variant'], title: string, description?: string) => {
      const id = crypto.randomUUID();
      setToasts((prev) => [...prev.slice(-3), { id, variant, title, description }]);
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
        const [healthRes, samplesRes, historyRes, integrationsRes] = await Promise.all([
          fetch('/api/health'),
          fetch('/api/samples'),
          fetch('/api/investigations'),
          fetch('/api/integrations'),
        ]);
        if (healthRes.ok) {
          const h = (await healthRes.json()) as { geminiConfigured: boolean };
          setGeminiConfigured(Boolean(h.geminiConfigured));
        }
        if (integrationsRes.ok) {
          const overview = (await integrationsRes.json()) as IntegrationsOverviewResponse;
          if (Array.isArray(overview.integrations)) {
            applyIntegrationsOverview(overview);
          }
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
            const preferredId =
              initialQuery.id && list.some((item) => item.id === initialQuery.id)
                ? initialQuery.id
                : list[0].id;
            const detailRes = await fetch(`/api/investigations/${preferredId}`);
            if (detailRes.ok) {
              const detail = (await detailRes.json()) as {
                investigation: InvestigationRecord;
              };
              setActiveInvestigation(detail.investigation);
              setSelectedEventLine(
                initialQuery.line ??
                  detail.investigation.summary.firstFailure?.lineNumber ??
                  null
              );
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pushToast]);

  useEffect(() => {
    return () => {
      pollCancelledRef.current = true;
    };
  }, []);

  const jobToProgressState = (job: AnalysisJobPublic): PipelineProgressState => {
    const ordered: AnalysisStageId[] = [
      'reading',
      'parsing',
      'patterns',
      'correlating',
      'root-cause',
      'recommendations',
    ];
    const completedStages: AnalysisStageId[] = ordered.filter((stageId) => {
      if (job.progress.stageDurationsMs[stageId] !== undefined) return true;
      const idx = ordered.indexOf(stageId) + 1;
      return job.status === 'completed' || job.status === 'completed_with_fallback'
        ? true
        : job.progress.stage !== 'queued' && idx < job.progress.stageIndex;
    });
    return {
      jobId: job.id,
      status: job.status,
      queuePosition: job.queuePosition,
      activeStage: job.progress.stage,
      completedStages,
      stageIndex: job.progress.stageIndex,
      totalStages: job.progress.totalStages,
      detail: job.progress.detail,
      sourceName: job.sourceName,
      linesProcessed: job.progress.linesProcessed,
      entriesParsed: job.progress.entriesParsed,
      bytesProcessed: job.progress.bytesProcessed,
      totalBytes: job.progress.totalBytes,
      stageDurationsMs: job.progress.stageDurationsMs,
      elapsedMs: job.elapsedMs,
    };
  };

  const pollJobUntilDone = async (
    jobId: string,
    onUpdate?: (job: AnalysisJobPublic) => void
  ): Promise<{
    job: AnalysisJobPublic;
    investigation?: InvestigationRecord;
  }> => {
    let attempt = 0;
    while (!pollCancelledRef.current) {
      const delayMs = attempt < 4 ? 300 : 650;
      await new Promise((resolve) => setTimeout(resolve, delayMs));
      if (pollCancelledRef.current) break;
      attempt += 1;

      const res = await fetch(`/api/jobs/${jobId}`);
      if (!res.ok) {
        const errJson = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(errJson.error ?? 'Failed to read analysis job status.');
      }
      const data = (await res.json()) as {
        job: AnalysisJobPublic;
        investigation?: InvestigationRecord;
      };
      onUpdate?.(data.job);

      if (
        data.job.status === 'completed' ||
        data.job.status === 'completed_with_fallback' ||
        data.job.status === 'failed' ||
        data.job.status === 'cancelled'
      ) {
        return data;
      }
    }
    throw new Error('Polling interrupted.');
  };

  const consumeAnalysisStream = async (
    response: Response,
    sourceName: string
  ): Promise<{
    investigation: InvestigationRecord;
    aiFallbackUsed: boolean;
    notice?: string;
  }> => {
    if (!response.ok) {
      const errJson = (await response.json().catch(() => ({}))) as { error?: string };
      throw new Error(errJson.error ?? 'Log analysis request failed.');
    }

    const contentType = response.headers.get('content-type') ?? '';
    if (!contentType.includes('application/x-ndjson') || !response.body) {
      const data = (await response.json()) as {
        jobId?: string;
        job?: AnalysisJobPublic;
        investigation?: InvestigationRecord;
        aiFallbackUsed?: boolean;
        notice?: string;
        error?: string;
      };

      if (data.jobId && data.job) {
        activeJobIdRef.current = data.jobId;
        setProgress(jobToProgressState(data.job));
        const finalData = await pollJobUntilDone(data.jobId, (job) => {
          setProgress(jobToProgressState(job));
        });
        if (finalData.job.status === 'cancelled') {
          throw new Error('Analysis cancelled.');
        }
        if (finalData.job.status === 'failed') {
          throw new Error(finalData.job.error ?? 'Analysis job failed.');
        }
        if (!finalData.investigation) {
          throw new Error('Completed job did not return an investigation.');
        }
        return {
          investigation: finalData.investigation,
          aiFallbackUsed: finalData.job.aiFallbackUsed,
          notice: finalData.job.notice,
        };
      }

      if (!data.investigation) throw new Error(data.error ?? 'No investigation returned.');
      return {
        investigation: data.investigation,
        aiFallbackUsed: Boolean(data.aiFallbackUsed),
        notice: data.notice,
      };
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    const completedStages: AnalysisStageId[] = [];
    let currentStage: AnalysisStageId = 'reading';
    let finalInvestigation: InvestigationRecord | null = null;
    let aiFallbackUsed = false;
    let notice: string | undefined;

    const processLine = (line: string) => {
      if (!line.trim()) return;
      const evt = JSON.parse(line) as AnalysisProgressEvent;
      if (evt.type === 'progress' && evt.stage) {
        if (currentStage !== evt.stage && !completedStages.includes(currentStage)) {
          completedStages.push(currentStage);
        }
        currentStage = evt.stage;
        setProgress({
          status: 'running',
          activeStage: evt.stage,
          completedStages: [...completedStages],
          stageIndex: evt.stageIndex ?? 1,
          totalStages: evt.totalStages ?? 6,
          detail: evt.detail ?? evt.label ?? 'Processing...',
          sourceName,
          linesProcessed: evt.linesProcessed,
          entriesParsed: evt.entriesParsed,
          bytesProcessed: evt.bytesProcessed,
          totalBytes: evt.totalBytes,
        });
      } else if (evt.type === 'complete' && evt.investigation) {
        finalInvestigation = evt.investigation;
        aiFallbackUsed = Boolean(evt.aiFallbackUsed);
        notice = evt.notice;
        setProgress({
          status: aiFallbackUsed ? 'completed_with_fallback' : 'completed',
          activeStage: 'recommendations',
          completedStages: [
            'reading',
            'parsing',
            'patterns',
            'correlating',
            'root-cause',
            'recommendations',
          ],
          stageIndex: 6,
          totalStages: 6,
          detail: 'Investigation complete',
          sourceName,
        });
      } else if (evt.type === 'error') {
        throw new Error(evt.error ?? 'Analysis failed.');
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        processLine(line);
      }
    }

    buffer += decoder.decode();
    if (buffer.trim()) {
      processLine(buffer);
    }

    if (!finalInvestigation) {
      throw new Error('Analysis stream terminated before returning an investigation.');
    }
    return { investigation: finalInvestigation, aiFallbackUsed, notice };
  };

  const handleCancelAnalysis = useCallback(async () => {
    const jobId = activeJobIdRef.current;
    if (!jobId) return;
    try {
      const res = await fetch(`/api/jobs/${jobId}`, { method: 'DELETE' });
      if (res.ok) {
        pushToast('info', 'Cancellation requested', 'Stopping analysis job...');
      }
    } catch {
      // Ignore cancel network failure
    }
  }, [pushToast]);

  const runAsyncAnalysis = async (
    sourceName: string,
    fetcher: () => Promise<Response>
  ) => {
    pollCancelledRef.current = false;
    activeJobIdRef.current = null;
    setAnalyzing(true);
    setProgress({
      status: 'queued',
      activeStage: 'queued',
      completedStages: [],
      stageIndex: 0,
      totalStages: 6,
      detail: 'Uploading and validating log stream...',
      sourceName,
    });

    try {
      const res = await fetcher();
      const result = await consumeAnalysisStream(res, sourceName);
      const record = result.investigation;
      setActiveInvestigation(record);
      setSelectedEventLine(record.summary.firstFailure?.lineNumber ?? null);
      setHighlightedLine(null);
      setExplorerLevelFilter('ALL');
      setExplorerServiceFilter('ALL');
      setChatError(null);
      setActiveNav('incidents');
      await refreshHistory();
      if (result.aiFallbackUsed) {
        pushToast(
          'info',
          'Saved with local rule engine',
          result.notice ??
            'AI analysis was temporarily unavailable. Your log data was preserved.'
        );
      } else {
        pushToast(
          'success',
          'Investigation ready',
          `${record.fileName} · ${record.summary.totalEntries} entries analyzed`
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Analysis failed.';
      if (/cancel/i.test(msg)) {
        pushToast('info', 'Analysis cancelled', `${sourceName} was stopped.`);
      } else {
        pushToast('error', 'Analysis failed', msg);
      }
    } finally {
      activeJobIdRef.current = null;
      setAnalyzing(false);
      setProgress(null);
    }
  };

  const handleUploadFile = (file: File, mode: 'auto' | 'local') => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('mode', mode);
    void runAsyncAnalysis(file.name, () =>
      fetch('/api/analyze/upload?async=true', {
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
    void runAsyncAnalysis(fileName, () =>
      fetch('/api/analyze/paste?async=true', {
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
    void runAsyncAnalysis(label, () =>
      fetch(`/api/analyze/sample/${sampleId}?async=true`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      })
    );
  };

  const handleReanalyze = async (mode: 'auto' | 'local') => {
    if (!activeInvestigation) return;
    setReanalyzing(true);
    pollCancelledRef.current = false;
    try {
      const res = await fetch(
        `/api/investigations/${activeInvestigation.id}/reanalyze?async=true`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode }),
        }
      );
      const data = (await res.json()) as {
        jobId?: string;
        job?: AnalysisJobPublic;
        investigation?: InvestigationRecord;
        aiFallbackUsed?: boolean;
        notice?: string;
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error ?? 'Re-analysis failed.');
      }

      let finalRecord = data.investigation;
      let fallbackUsed = Boolean(data.aiFallbackUsed);
      let notice = data.notice;

      if (data.jobId) {
        const finalData = await pollJobUntilDone(data.jobId);
        if (finalData.job.status === 'failed') {
          throw new Error(finalData.job.error ?? 'Re-analysis failed.');
        }
        finalRecord = finalData.investigation;
        fallbackUsed = finalData.job.aiFallbackUsed;
        notice = finalData.job.notice;
      }

      if (!finalRecord) {
        throw new Error('Re-analysis did not return an updated investigation.');
      }
      setActiveInvestigation(finalRecord);
      await refreshHistory();
      if (fallbackUsed) {
        pushToast(
          'info',
          'Updated with local rule engine',
          notice ?? 'AI was temporarily unavailable; previous log data remained intact.'
        );
      } else {
        pushToast(
          'success',
          'Root cause updated',
          finalRecord.rootCauseReport.mode === 'gemini'
            ? 'Re-analyzed with Google Gemini'
            : 'Re-analyzed with Local Rule Engine'
        );
      }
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

  const refreshAnalytics = useCallback(async () => {
    setAnalyticsLoading(true);
    try {
      const res = await fetch('/api/intelligence/analytics');
      if (!res.ok) return;
      const data = (await res.json()) as { analytics?: HistoricalAnalytics };
      if (data.analytics) setAnalytics(data.analytics);
    } catch {
      // Non-blocking background analytics fetch
    } finally {
      setAnalyticsLoading(false);
    }
  }, []);

  const handleSaveKnowledge = async (patch: {
    category: IncidentCategory;
    verifiedRootCause: string | null;
    verifiedBy: string | null;
    approvedResolution: string | null;
    resolutionApprovedBy: string | null;
  }) => {
    if (!activeInvestigation) return;
    setSavingKnowledge(true);
    try {
      const res = await fetch(`/api/investigations/${activeInvestigation.id}/knowledge`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = (await res.json()) as {
        investigation?: InvestigationRecord;
        error?: string;
      };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error ?? 'Could not save verified knowledge.');
      }
      setActiveInvestigation(data.investigation);
      await Promise.all([refreshHistory(), refreshAnalytics()]);
      pushToast('success', 'Verified incident knowledge saved');
    } catch (err) {
      pushToast('error', 'Save failed', err instanceof Error ? err.message : undefined);
    } finally {
      setSavingKnowledge(false);
    }
  };

  const handleCompareIncidents = async (sourceId: string, targetId: string) => {
    setCompareOpen(true);
    setCompareLoading(true);
    setCompareError(null);
    setComparison(null);
    try {
      const res = await fetch(`/api/investigations/${sourceId}/compare/${targetId}`);
      const data = (await res.json()) as {
        comparison?: IncidentComparison;
        error?: string;
      };
      if (!res.ok || !data.comparison) {
        throw new Error(data.error ?? 'Could not compare incidents.');
      }
      setComparison(data.comparison);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : 'Comparison failed.');
    } finally {
      setCompareLoading(false);
    }
  };

  const handleSubmitMatchVerdict = async (params: {
    sourceId: string;
    targetId: string;
    verdict: MatchVerdict;
    note: string;
    verifiedBy: string;
  }) => {
    setSavingVerdict(true);
    try {
      const res = await fetch(
        `/api/investigations/${params.sourceId}/matches/${params.targetId}/verify`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            verdict: params.verdict,
            note: params.note,
            verifiedBy: params.verifiedBy,
          }),
        }
      );
      const data = (await res.json()) as {
        similarIncidents?: InvestigationRecord['similarIncidents'];
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error ?? 'Could not save verification.');
      }
      if (activeInvestigation?.id === params.sourceId && data.similarIncidents) {
        setActiveInvestigation((prev) =>
          prev ? { ...prev, similarIncidents: data.similarIncidents } : prev
        );
      }
      await Promise.all([
        handleCompareIncidents(params.sourceId, params.targetId),
        refreshHistory(),
        refreshAnalytics(),
      ]);
      pushToast('success', `Match marked as ${params.verdict}`);
    } catch (err) {
      pushToast('error', 'Verification failed', err instanceof Error ? err.message : undefined);
    } finally {
      setSavingVerdict(false);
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
      setExplorerServiceFilter('ALL');
      setChatError(null);
      setActiveNav('incidents');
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

  const handleClearChat = async () => {
    if (!activeInvestigation) return;
    setChatError(null);
    try {
      const res = await fetch(`/api/investigations/${activeInvestigation.id}/chat`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(data.error ?? 'Could not clear conversation.');
      }
      setActiveInvestigation((prev) => (prev ? { ...prev, chatMessages: [] } : prev));
      pushToast('info', 'Conversation cleared');
    } catch (err) {
      pushToast('error', 'Clear failed', err instanceof Error ? err.message : undefined);
    }
  };

  const handleInspectLineInTimeline = (lineNumber: number) => {
    setSelectedEventLine(lineNumber);
    setActiveNav('incidents');
  };

  const handleOpenExplorerAtLine = (lineNumber: number) => {
    setExplorerLevelFilter('ALL');
    setExplorerServiceFilter('ALL');
    setHighlightedLine(lineNumber);
    setActiveNav('explorer');
  };

  const handleOpenExplorerWithLevel = (
    level: 'ALL' | LogLevel,
    service = 'ALL',
    viewMode: 'flat' | 'grouped' = 'flat'
  ) => {
    setHighlightedLine(null);
    setExplorerLevelFilter(level);
    setExplorerServiceFilter(service);
    setExplorerViewMode(viewMode);
    setActiveNav('explorer');
  };

  const handleOpenExplorerForService = (service: string, level: 'ALL' | LogLevel) => {
    setHighlightedLine(null);
    setExplorerServiceFilter(service);
    setExplorerLevelFilter(level);
    setExplorerViewMode('flat');
    setActiveNav('explorer');
  };

  const handleOpenActiveIncidents = () => {
    setHistoryStatusFilter('active');
    setActiveNav('history');
  };

  const handleInspectBucketInTimeline = (bucket: TimeSeriesBucket) => {
    setPendingTimelineBucket(bucket);
    setActiveNav('incidents');
  };

  const handleAskAiAboutEvent = (entry: ParsedLogEntry) => {
    setAssistantDraft(
      `What caused line ${entry.lineNumber} (${entry.level} in ${entry.service}): "${entry.message.slice(0, 120)}"?`
    );
    setAssistantOpen(true);
  };

  const handleNavigate = (tab: string) => {
    if (VALID_NAV_IDS.has(tab as NavSection)) {
      setActiveNav(tab as NavSection);
    }
  };

  const navLabel =
    activeNav === 'upload'
      ? 'Upload Logs'
      : PRIMARY_NAV_ITEMS.find((n) => n.id === activeNav)?.label ?? 'Overview';

  const activeStatusMeta = activeInvestigation
    ? STATUS_META[activeInvestigation.status] ?? STATUS_META.open
    : null;

  return (
    <div className="min-h-screen bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-900 dark:text-[#e6eaf2] flex">
      {/* Skip to main content for keyboard navigation */}
      <a
        href="#workspace-main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[60] focus:rounded-md focus:bg-blue-600 focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-white"
      >
        Skip to workspace content
      </a>

      {/* Persistent Collapsible Sidebar (exact 7 sections) */}
      <aside
        aria-label="Workspace navigation"
        className={`hidden lg:flex shrink-0 flex-col border-r border-[#e3e7ed] dark:border-[#1e2430] bg-white dark:bg-[#10131a] transition-[width] duration-200 ${
          sidebarCollapsed ? 'w-[64px]' : 'w-60'
        }`}
      >
        <div className="flex items-center justify-between border-b border-[#e3e7ed] dark:border-[#1e2430] px-3.5 py-3.5">
          <button
            type="button"
            onClick={() => setActiveNav('overview')}
            className="flex items-center gap-2.5 overflow-hidden text-left"
          >
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-blue-600 text-white">
              <Activity className="h-4 w-4" />
            </div>
            {!sidebarCollapsed && (
              <span className="font-display text-sm font-bold tracking-tight text-neutral-900 dark:text-white whitespace-nowrap">
                LogSense AI
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="rounded p-1 text-neutral-500 dark:text-[#8693ab] transition-colors hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white shrink-0"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 px-2 py-3">
          {PRIMARY_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                title={sidebarCollapsed ? item.label : undefined}
                onClick={() => setActiveNav(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors duration-150 whitespace-nowrap ${
                  sidebarCollapsed ? 'justify-center px-2' : ''
                } ${
                  active
                    ? 'bg-blue-500/12 text-blue-700 dark:text-blue-400'
                    : 'text-neutral-600 dark:text-[#94a0b8] hover:bg-neutral-100 dark:hover:bg-[#161a23] hover:text-neutral-900 dark:hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!sidebarCollapsed && <span>{item.label}</span>}
              </button>
            );
          })}

          <div className="my-2.5 border-t border-[#e3e7ed] dark:border-[#1e2430]" />

          <button
            type="button"
            title={sidebarCollapsed ? 'AI Assistant (Ctrl+J)' : undefined}
            onClick={() => setAssistantOpen(true)}
            className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] transition-colors duration-150 hover:bg-neutral-100 dark:hover:bg-[#161a23] hover:text-neutral-900 dark:hover:text-white whitespace-nowrap ${
              sidebarCollapsed ? 'justify-center px-2' : 'justify-between'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <MessageSquare className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
              {!sidebarCollapsed && <span>AI Assistant</span>}
            </span>
            {!sidebarCollapsed && (
              <kbd className="font-mono text-[10px] text-neutral-400 dark:text-[#7a869e]">
                ⌘J
              </kbd>
            )}
          </button>
        </nav>

        {/* Active Investigation & Theme Footer */}
        <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] p-3 space-y-2.5">
          {!sidebarCollapsed &&
            (activeInvestigation ? (
              <button
                type="button"
                onClick={() => setActiveNav('incidents')}
                className="block w-full rounded-md bg-[#f5f6f8] dark:bg-[#0a0c10] border border-[#e3e7ed] dark:border-[#232936] px-3 py-2 text-left space-y-0.5 transition-colors hover:border-blue-500/60"
              >
                <div className="flex items-center justify-between text-[11px] text-neutral-500 dark:text-[#8693ab]">
                  <span>Active case</span>
                  {activeStatusMeta && (
                    <span className={`font-medium ${activeStatusMeta.textClass}`}>
                      {activeStatusMeta.label}
                    </span>
                  )}
                </div>
                <p className="truncate font-mono text-xs text-neutral-900 dark:text-[#e6eaf2]">
                  {activeInvestigation.fileName}
                </p>
                <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
                  {activeInvestigation.summary.severityCounts.ERROR} err ·{' '}
                  {activeInvestigation.summary.severityCounts.CRITICAL +
                    activeInvestigation.summary.severityCounts.FATAL}{' '}
                  crit
                </p>
              </button>
            ) : (
              <p className="px-1 text-[11px] text-neutral-500 dark:text-[#7a869e]">
                No active investigation.
              </p>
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
            title={settings.theme === 'dark' ? 'Switch to light mode' : 'Switch to obsidian dark'}
            className={`flex w-full items-center gap-2 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] px-2.5 py-1.5 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] transition-colors hover:border-neutral-400 dark:hover:border-[#2f3747] ${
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
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-[#e3e7ed] dark:border-[#1e2430] bg-white dark:bg-[#10131a]">
            <div className="flex items-center justify-between border-b border-[#e3e7ed] dark:border-[#1e2430] px-4 py-3.5">
              <div className="flex items-center gap-2">
                <div className="flex h-6 w-6 items-center justify-center rounded-md bg-blue-600 text-white">
                  <Activity className="h-3.5 w-3.5" />
                </div>
                <span className="font-display text-sm font-bold text-neutral-900 dark:text-white">
                  LogSense AI
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="rounded p-1 text-neutral-500 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="flex-1 space-y-0.5 px-2 py-3">
              {PRIMARY_NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    onClick={() => {
                      setActiveNav(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                      active
                        ? 'bg-blue-500/12 text-blue-700 dark:text-blue-400'
                        : 'text-neutral-600 dark:text-[#94a0b8] hover:bg-neutral-100 dark:hover:bg-[#161a23]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}

              <div className="my-2 border-t border-[#e3e7ed] dark:border-[#1e2430]" />

              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setAssistantOpen(true);
                }}
                className="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium text-neutral-700 dark:text-[#c7d0e0] hover:bg-neutral-100 dark:hover:bg-[#161a23]"
              >
                <MessageSquare className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                <span>AI Assistant</span>
              </button>
            </nav>
            <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] p-3">
              <button
                type="button"
                onClick={() =>
                  updateSettings({
                    ...settings,
                    theme: settings.theme === 'dark' ? 'light' : 'dark',
                  })
                }
                className="flex w-full items-center gap-2 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3 py-2 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0]"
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
        <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-[#e3e7ed] dark:border-[#1e2430] bg-white/95 dark:bg-[#0a0c10]/95 px-4 sm:px-6 py-3 backdrop-blur-xs">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-1.5 text-neutral-500 dark:text-[#8693ab] hover:bg-neutral-100 dark:hover:bg-[#161a23] hover:text-neutral-900 dark:hover:text-white lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="font-display font-medium text-neutral-900 dark:text-white whitespace-nowrap">
                {navLabel}
              </span>
              {activeInvestigation && (
                <>
                  <span className="text-neutral-400 dark:text-[#2f3747]" aria-hidden="true">
                    /
                  </span>
                  <span className="font-mono text-xs text-neutral-600 dark:text-[#8693ab] truncate">
                    {activeInvestigation.fileName}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              aria-label="Keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              className="hidden sm:inline-flex items-center justify-center rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] p-1.5 text-neutral-600 dark:text-[#94a0b8] transition-colors hover:border-blue-500 hover:text-neutral-900 dark:hover:text-white shrink-0"
            >
              <Keyboard className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setAssistantOpen(true)}
              aria-label="Open AI Assistant drawer"
              className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            >
              <MessageSquare className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
              <span className="hidden sm:inline">Ask AI</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveNav('upload')}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Upload logs</span>
            </button>
          </div>
        </header>

        <main
          id="workspace-main"
          className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6 space-y-5"
        >
          {analyzing && progress && activeNav !== 'upload' && (
            <AnalysisProgressPanel progress={progress} onCancel={handleCancelAnalysis} />
          )}

          <div key={activeNav} className="animate-view-enter space-y-5">
            {activeNav === 'overview' && (
              <OverviewView
                investigation={activeInvestigation}
                history={history}
                samples={samples}
                loading={analyzing}
                bootstrapping={bootstrapping}
                onNavigate={handleNavigate}
                onOpenExplorerWithLevel={handleOpenExplorerWithLevel}
                onOpenActiveIncidents={handleOpenActiveIncidents}
                onInspectBucketInTimeline={handleInspectBucketInTimeline}
                onOpenInvestigation={handleOpenInvestigation}
                onUpdateStatus={handleUpdateStatus}
                onRunSample={(id) => handleRunSample(id)}
                onInspectLine={handleInspectLineInTimeline}
                onNotify={pushToast}
              />
            )}

            {activeNav === 'explorer' && (
              <LogExplorerView
                investigation={activeInvestigation}
                highlightedLine={highlightedLine}
                initialLevelFilter={explorerLevelFilter}
                initialServiceFilter={explorerServiceFilter}
                initialViewMode={explorerViewMode}
                settings={settings}
                onClearHighlight={() => setHighlightedLine(null)}
                onNavigateUpload={() => setActiveNav('upload')}
                onInspectLineInTimeline={handleInspectLineInTimeline}
                onAskAiAboutEvent={handleAskAiAboutEvent}
                onNotify={pushToast}
              />
            )}

            {activeNav === 'ai-investigation' && (
              <RootCauseView
                investigation={activeInvestigation}
                geminiConfigured={geminiConfigured}
                reanalyzing={reanalyzing}
                chatSending={chatSending}
                chatError={chatError}
                onReanalyze={handleReanalyze}
                onUpdateStatus={handleUpdateStatus}
                onSendQuestion={handleSendQuestion}
                onClearChat={handleClearChat}
                onInspectLine={handleInspectLineInTimeline}
                onOpenInvestigation={handleOpenInvestigation}
                savingKnowledge={savingKnowledge}
                onSaveKnowledge={handleSaveKnowledge}
                onCompareMatch={(targetId) => {
                  if (activeInvestigation) {
                    void handleCompareIncidents(activeInvestigation.id, targetId);
                  }
                }}
                onOpenExplorerWithLevel={(level) => handleOpenExplorerWithLevel(level)}
                onOpenAssistantDrawer={() => setAssistantOpen(true)}
                onNavigateUpload={() => setActiveNav('upload')}
                slackReady={slackReady}
                githubIssueReady={githubIssueReady}
                onNotify={pushToast}
              />
            )}

            {activeNav === 'incidents' && (
              <TimelineView
                investigation={activeInvestigation}
                history={history}
                samples={samples}
                loading={analyzing}
                bootstrapping={bootstrapping}
                settings={settings}
                assistantOpen={assistantOpen}
                selectedEventLine={selectedEventLine}
                initialBucket={pendingTimelineBucket}
                onClearInitialBucket={() => setPendingTimelineBucket(null)}
                onSelectEventLine={setSelectedEventLine}
                onOpenExplorerWithLevel={handleOpenExplorerWithLevel}
                onOpenExplorerAtLine={handleOpenExplorerAtLine}
                onOpenInvestigation={handleOpenInvestigation}
                onUpdateStatus={handleUpdateStatus}
                onRunSample={(id) => handleRunSample(id)}
                onNavigate={handleNavigate}
                onAskAiAboutEvent={handleAskAiAboutEvent}
                onNotify={pushToast}
              />
            )}

            {activeNav === 'services' && (
              <ServiceHealthView
                investigation={activeInvestigation}
                onOpenExplorerForService={handleOpenExplorerForService}
                onInspectLine={handleInspectLineInTimeline}
                onAskAiAboutEvent={handleAskAiAboutEvent}
                onNavigateUpload={() => setActiveNav('upload')}
                onNotify={pushToast}
              />
            )}

            {activeNav === 'history' && (
              <HistoryView
                history={history}
                activeInvestigation={activeInvestigation}
                activeId={activeInvestigation?.id ?? null}
                analytics={analytics}
                analyticsLoading={analyticsLoading}
                initialStatusFilter={historyStatusFilter}
                onRefreshAnalytics={refreshAnalytics}
                onCompare={(sourceId, targetId) => void handleCompareIncidents(sourceId, targetId)}
                onOpen={handleOpenInvestigation}
                onDelete={handleDeleteInvestigation}
                onNavigateUpload={() => setActiveNav('upload')}
                onNotify={pushToast}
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
                onCancelAnalysis={handleCancelAnalysis}
              />
            )}

            {activeNav === 'settings' && (
              <SettingsView
                settings={settings}
                geminiConfigured={geminiConfigured}
                savedCount={history.length}
                onUpdateSettings={updateSettings}
                onResetSettings={resetSettings}
                onOpenInvestigation={(id) => {
                  void refreshHistory();
                  void handleOpenInvestigation(id);
                }}
                onIntegrationsChanged={applyIntegrationsOverview}
                onNotify={pushToast}
              />
            )}
          </div>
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
        onClearChat={handleClearChat}
        onInspectLine={handleInspectLineInTimeline}
        onOpenInvestigation={handleOpenInvestigation}
        onNavigateUpload={() => setActiveNav('upload')}
        onNotify={pushToast}
      />

      <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />

      {compareOpen && (
        <HistoricalMatchCompareModal
          comparison={comparison}
          loading={compareLoading}
          error={compareError}
          savingVerdict={savingVerdict}
          onClose={() => setCompareOpen(false)}
          onSubmitVerdict={(params) => void handleSubmitMatchVerdict(params)}
          onOpenInvestigation={(id) => {
            setCompareOpen(false);
            void handleOpenInvestigation(id);
          }}
        />
      )}

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
