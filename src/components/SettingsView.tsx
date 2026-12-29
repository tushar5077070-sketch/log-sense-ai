import { useState } from 'react';
import { Database, Moon, Plug, SlidersHorizontal, ShieldCheck, Sun } from 'lucide-react';
import type { IntegrationsOverviewResponse, WorkspaceSettings } from '../types/logsense';
import { IntegrationsPanel } from './IntegrationsPanel';
import { PageHeader, SectionCard } from './ui/DesignSystem';

interface SettingsViewProps {
  settings: WorkspaceSettings;
  geminiConfigured: boolean;
  savedCount: number;
  initialTab?: 'preferences' | 'integrations';
  onUpdateSettings: (next: WorkspaceSettings) => void;
  onResetSettings: () => void;
  onOpenInvestigation?: (id: string) => void;
  onIntegrationsChanged?: (overview: IntegrationsOverviewResponse) => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export function SettingsView({
  settings,
  geminiConfigured,
  savedCount,
  initialTab = 'preferences',
  onUpdateSettings,
  onResetSettings,
  onOpenInvestigation,
  onIntegrationsChanged,
  onNotify,
}: SettingsViewProps) {
  const [activeTab, setActiveTab] = useState<'preferences' | 'integrations'>(initialTab);

  return (
    <div className="max-w-4xl space-y-5">
      <PageHeader
        title="Settings"
        description="Configure workspace preferences and connect real developer infrastructure integrations."
      />

      {/* Tab switcher */}
      <div
        role="tablist"
        aria-label="Settings sections"
        className="inline-flex rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-1 gap-1"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'preferences'}
          onClick={() => setActiveTab('preferences')}
          className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === 'preferences'
              ? 'bg-blue-500/12 text-blue-700 dark:text-blue-400'
              : 'text-neutral-600 dark:text-[#94a0b8] hover:text-neutral-900 dark:hover:text-white'
          }`}
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          Preferences
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'integrations'}
          onClick={() => setActiveTab('integrations')}
          className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === 'integrations'
              ? 'bg-blue-500/12 text-blue-700 dark:text-blue-400'
              : 'text-neutral-600 dark:text-[#94a0b8] hover:text-neutral-900 dark:hover:text-white'
          }`}
        >
          <Plug className="h-3.5 w-3.5" />
          Integrations
        </button>
      </div>

      {activeTab === 'integrations' ? (
        <IntegrationsPanel
          onNotify={onNotify}
          onOpenInvestigation={onOpenInvestigation}
          onIntegrationsChanged={onIntegrationsChanged}
        />
      ) : (
        <div className="max-w-3xl space-y-5">
          <SectionCard
            title="Workspace preferences"
            subtitle="Preferences are saved in this browser and applied immediately."
          >
            <div className="space-y-6">
              {/* Theme */}
              <div className="space-y-2">
                <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                  Interface theme
                </p>
                <div className="flex flex-wrap gap-2 pt-0.5">
                  <button
                    type="button"
                    aria-pressed={settings.theme === 'dark'}
                    onClick={() => onUpdateSettings({ ...settings, theme: 'dark' })}
                    className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-medium transition-colors duration-150 ${
                      settings.theme === 'dark'
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                        : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                    }`}
                  >
                    <Moon className="h-3.5 w-3.5" />
                    Obsidian dark
                  </button>
                  <button
                    type="button"
                    aria-pressed={settings.theme === 'light'}
                    onClick={() => onUpdateSettings({ ...settings, theme: 'light' })}
                    className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-medium transition-colors duration-150 ${
                      settings.theme === 'light'
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                        : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                    }`}
                  >
                    <Sun className="h-3.5 w-3.5" />
                    Light mode
                  </button>
                </div>
              </div>

              {/* Default Engine */}
              <div className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
                <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                  Default analysis engine
                </p>
                <div className="flex flex-wrap gap-2 pt-0.5">
                  <button
                    type="button"
                    aria-pressed={settings.defaultAnalysisMode === 'auto'}
                    onClick={() => onUpdateSettings({ ...settings, defaultAnalysisMode: 'auto' })}
                    className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors duration-150 ${
                      settings.defaultAnalysisMode === 'auto'
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                        : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                    }`}
                  >
                    Auto (Gemini AI + fallback)
                  </button>
                  <button
                    type="button"
                    aria-pressed={settings.defaultAnalysisMode === 'local'}
                    onClick={() => onUpdateSettings({ ...settings, defaultAnalysisMode: 'local' })}
                    className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors duration-150 ${
                      settings.defaultAnalysisMode === 'local'
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                        : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                    }`}
                  >
                    Local rule engine only
                  </button>
                </div>
              </div>

              {/* Rows Per Page */}
              <div className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
                <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                  Log explorer rows per page
                </p>
                <div className="flex flex-wrap gap-2 pt-0.5">
                  {([25, 50, 100, 250] as const).map((size) => (
                    <button
                      key={size}
                      type="button"
                      aria-pressed={settings.explorerPageSize === size}
                      onClick={() => onUpdateSettings({ ...settings, explorerPageSize: size })}
                      className={`rounded-md border px-3 py-1.5 font-mono text-xs tabular-nums transition-colors duration-150 ${
                        settings.explorerPageSize === size
                          ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                          : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                      }`}
                    >
                      {size} rows
                    </button>
                  ))}
                </div>
              </div>

              {/* Timestamp Format */}
              <div className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
                <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                  Timestamp display format
                </p>
                <div className="flex flex-wrap gap-2 pt-0.5">
                  <button
                    type="button"
                    aria-pressed={settings.timestampFormat === 'utc'}
                    onClick={() => onUpdateSettings({ ...settings, timestampFormat: 'utc' })}
                    className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors duration-150 ${
                      settings.timestampFormat === 'utc'
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                        : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                    }`}
                  >
                    UTC ISO-8601
                  </button>
                  <button
                    type="button"
                    aria-pressed={settings.timestampFormat === 'local'}
                    onClick={() => onUpdateSettings({ ...settings, timestampFormat: 'local' })}
                    className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors duration-150 ${
                      settings.timestampFormat === 'local'
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                        : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#3b465a]'
                    }`}
                  >
                    Browser local time
                  </button>
                </div>
              </div>

              {/* Templates Toggle */}
              <div className="flex items-center justify-between gap-4 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
                <div>
                  <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                    Show normalized pattern templates
                  </p>
                  <p className="text-xs text-neutral-600 dark:text-[#94a0b8]">
                    Display extracted structural templates inside the event context panel.
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.showNormalizedTemplates}
                  onClick={() =>
                    onUpdateSettings({
                      ...settings,
                      showNormalizedTemplates: !settings.showNormalizedTemplates,
                    })
                  }
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                    settings.showNormalizedTemplates
                      ? 'bg-blue-600'
                      : 'bg-neutral-300 dark:bg-[#2f3747]'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                      settings.showNormalizedTemplates ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              <div className="flex justify-end border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
                <button
                  type="button"
                  onClick={onResetSettings}
                  className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3.5 py-1.5 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] transition-colors hover:border-blue-500"
                >
                  Reset defaults
                </button>
              </div>
            </div>
          </SectionCard>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-1.5">
              <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400 text-xs font-semibold">
                <ShieldCheck className="h-4 w-4" />
                Privacy &amp; redaction
              </div>
              <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                Tokens and credentials are scrubbed server-side before storage or Gemini analysis.
              </p>
              <p className="font-mono text-[11px] text-neutral-700 dark:text-[#c7d0e0]">
                Gemini integration: {geminiConfigured ? 'Configured' : 'Local fallback'}
              </p>
            </div>

            <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-1.5">
              <div className="flex items-center gap-2 text-blue-600 dark:text-blue-400 text-xs font-semibold">
                <Database className="h-4 w-4" />
                Server-side SQLite storage
              </div>
              <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                Investigations, detected patterns, and AI assistant conversations persist on the server in SQLite.
              </p>
              <p className="font-mono text-[11px] tabular-nums text-neutral-700 dark:text-[#c7d0e0]">
                Saved investigations: {savedCount}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

