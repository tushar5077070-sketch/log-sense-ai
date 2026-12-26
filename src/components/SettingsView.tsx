import { Database, Moon, ShieldCheck, Sun } from 'lucide-react';
import type { WorkspaceSettings } from '../types/logsense';

interface SettingsViewProps {
  settings: WorkspaceSettings;
  geminiConfigured: boolean;
  savedCount: number;
  onUpdateSettings: (next: WorkspaceSettings) => void;
  onResetSettings: () => void;
}

export function SettingsView({
  settings,
  geminiConfigured,
  savedCount,
  onUpdateSettings,
  onResetSettings,
}: SettingsViewProps) {
  return (
    <div className="max-w-3xl space-y-5">
      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-6 space-y-6">
        <div>
          <h1 className="text-base font-semibold text-neutral-900 dark:text-white">
            Workspace preferences
          </h1>
          <p className="mt-0.5 text-xs text-neutral-600 dark:text-neutral-400">
            Configure theme, default analysis engine, pagination size, and timestamp display format.
          </p>
        </div>

        {/* Theme */}
        <div className="space-y-2 border-t border-neutral-200 dark:border-[#222732] pt-5">
          <p className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
            Interface theme
          </p>
          <div className="flex flex-wrap gap-2 pt-0.5">
            <button
              type="button"
              aria-pressed={settings.theme === 'dark'}
              onClick={() => onUpdateSettings({ ...settings, theme: 'dark' })}
              className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.theme === 'dark'
                  ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                  : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
              }`}
            >
              <Moon className="h-3.5 w-3.5" />
              Charcoal dark
            </button>
            <button
              type="button"
              aria-pressed={settings.theme === 'light'}
              onClick={() => onUpdateSettings({ ...settings, theme: 'light' })}
              className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.theme === 'light'
                  ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                  : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
              }`}
            >
              <Sun className="h-3.5 w-3.5" />
              Light mode
            </button>
          </div>
        </div>

        {/* Default Engine */}
        <div className="space-y-2 border-t border-neutral-200 dark:border-[#222732] pt-5">
          <p className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
            Default analysis engine
          </p>
          <div className="flex flex-wrap gap-2 pt-0.5">
            <button
              type="button"
              aria-pressed={settings.defaultAnalysisMode === 'auto'}
              onClick={() => onUpdateSettings({ ...settings, defaultAnalysisMode: 'auto' })}
              className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.defaultAnalysisMode === 'auto'
                  ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                  : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
              }`}
            >
              Auto (Gemini AI + fallback)
            </button>
            <button
              type="button"
              aria-pressed={settings.defaultAnalysisMode === 'local'}
              onClick={() => onUpdateSettings({ ...settings, defaultAnalysisMode: 'local' })}
              className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.defaultAnalysisMode === 'local'
                  ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                  : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
              }`}
            >
              Local rule engine only
            </button>
          </div>
        </div>

        {/* Rows Per Page */}
        <div className="space-y-2 border-t border-neutral-200 dark:border-[#222732] pt-5">
          <p className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
            Log explorer rows per page
          </p>
          <div className="flex flex-wrap gap-2 pt-0.5">
            {([25, 50, 100, 250] as const).map((size) => (
              <button
                key={size}
                type="button"
                aria-pressed={settings.explorerPageSize === size}
                onClick={() => onUpdateSettings({ ...settings, explorerPageSize: size })}
                className={`rounded-md border px-3 py-1.5 font-mono text-xs tabular-nums transition-colors ${
                  settings.explorerPageSize === size
                    ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                    : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
                }`}
              >
                {size} rows
              </button>
            ))}
          </div>
        </div>

        {/* Timestamp Format */}
        <div className="space-y-2 border-t border-neutral-200 dark:border-[#222732] pt-5">
          <p className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
            Timestamp display format
          </p>
          <div className="flex flex-wrap gap-2 pt-0.5">
            <button
              type="button"
              aria-pressed={settings.timestampFormat === 'utc'}
              onClick={() => onUpdateSettings({ ...settings, timestampFormat: 'utc' })}
              className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.timestampFormat === 'utc'
                  ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                  : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
              }`}
            >
              UTC ISO-8601
            </button>
            <button
              type="button"
              aria-pressed={settings.timestampFormat === 'local'}
              onClick={() => onUpdateSettings({ ...settings, timestampFormat: 'local' })}
              className={`rounded-md border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.timestampFormat === 'local'
                  ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-white'
                  : 'border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] text-neutral-700 dark:text-neutral-300 hover:border-neutral-400'
              }`}
            >
              Browser local time
            </button>
          </div>
        </div>

        {/* Templates Toggle */}
        <div className="flex items-center justify-between gap-4 border-t border-neutral-200 dark:border-[#222732] pt-5">
          <div>
            <p className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
              Show normalized pattern templates
            </p>
            <p className="text-xs text-neutral-600 dark:text-neutral-400">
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
              settings.showNormalizedTemplates ? 'bg-blue-600' : 'bg-neutral-300 dark:bg-[#2e3442]'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                settings.showNormalizedTemplates ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>

        <div className="flex justify-end border-t border-neutral-200 dark:border-[#222732] pt-4">
          <button
            type="button"
            onClick={onResetSettings}
            className="rounded-md border border-neutral-300 dark:border-[#2e3442] px-3.5 py-1.5 text-xs text-neutral-700 dark:text-neutral-300 hover:border-neutral-400"
          >
            Reset defaults
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400 text-xs font-semibold">
            <ShieldCheck className="h-4 w-4" />
            Privacy &amp; redaction
          </div>
          <p className="text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
            Tokens and credentials are scrubbed server-side before storage or Gemini analysis.
          </p>
          <p className="font-mono text-[11px] text-neutral-700 dark:text-neutral-300">
            Gemini integration: {geminiConfigured ? 'Configured' : 'Local fallback'}
          </p>
        </div>

        <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-blue-600 dark:text-blue-400 text-xs font-semibold">
            <Database className="h-4 w-4" />
            Local SQLite storage
          </div>
          <p className="text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
            Investigations, patterns, and AI assistant conversations persist locally.
          </p>
          <p className="font-mono text-[11px] tabular-nums text-neutral-700 dark:text-neutral-300">
            Saved investigations: {savedCount}
          </p>
        </div>
      </div>
    </div>
  );
}
