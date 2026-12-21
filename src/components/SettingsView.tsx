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
    <div className="max-w-3xl space-y-6">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-6 space-y-6 shadow-xs dark:shadow-none">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Workspace Preferences
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Configure appearance theme, default analysis behavior, Log Explorer pagination, and timestamp formatting.
          </p>
        </div>

        {/* Theme Switcher */}
        <div className="space-y-2 border-t border-slate-200 dark:border-slate-800/80 pt-5">
          <label className="block text-xs font-semibold text-slate-800 dark:text-slate-200">
            Interface Theme
          </label>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Switch between dark observability mode and high-contrast light mode.
          </p>
          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              onClick={() => onUpdateSettings({ ...settings, theme: 'dark' })}
              className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.theme === 'dark'
                  ? 'border-blue-500 bg-blue-500/15 text-blue-600 dark:text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
              }`}
            >
              <Moon className="h-3.5 w-3.5" />
              Dark Observability
            </button>
            <button
              type="button"
              onClick={() => onUpdateSettings({ ...settings, theme: 'light' })}
              className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.theme === 'light'
                  ? 'border-blue-500 bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
              }`}
            >
              <Sun className="h-3.5 w-3.5" />
              Light Mode
            </button>
          </div>
        </div>

        {/* Default Analysis Engine */}
        <div className="space-y-2 border-t border-slate-200 dark:border-slate-800/80 pt-5">
          <label className="block text-xs font-semibold text-slate-800 dark:text-slate-200">
            Default Analysis Engine
          </label>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Select whether new investigations use Google Gemini AI by default or run strictly offline with local rules.
          </p>
          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              onClick={() =>
                onUpdateSettings({ ...settings, defaultAnalysisMode: 'auto' })
              }
              className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.defaultAnalysisMode === 'auto'
                  ? 'border-blue-500 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
              }`}
            >
              Auto (Gemini AI + Local Fallback)
            </button>
            <button
              type="button"
              onClick={() =>
                onUpdateSettings({ ...settings, defaultAnalysisMode: 'local' })
              }
              className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.defaultAnalysisMode === 'local'
                  ? 'border-purple-500 bg-purple-50 dark:bg-purple-500/15 text-purple-700 dark:text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
              }`}
            >
              Local Rule-Based Engine Only
            </button>
          </div>
        </div>

        {/* Log Explorer Page Size */}
        <div className="space-y-2 border-t border-slate-200 dark:border-slate-800/80 pt-5">
          <label className="block text-xs font-semibold text-slate-800 dark:text-slate-200">
            Log Explorer Rows Per Page
          </label>
          <div className="flex flex-wrap gap-2 pt-1">
            {([25, 50, 100, 250] as const).map((size) => (
              <button
                key={size}
                type="button"
                onClick={() =>
                  onUpdateSettings({ ...settings, explorerPageSize: size })
                }
                className={`rounded-lg border px-3 py-1.5 font-mono text-xs tabular-nums transition-colors ${
                  settings.explorerPageSize === size
                    ? 'border-blue-500 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-white'
                    : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
                }`}
              >
                {size} rows
              </button>
            ))}
          </div>
        </div>

        {/* Timestamp Display */}
        <div className="space-y-2 border-t border-slate-200 dark:border-slate-800/80 pt-5">
          <label className="block text-xs font-semibold text-slate-800 dark:text-slate-200">
            Timestamp Display Format
          </label>
          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              onClick={() =>
                onUpdateSettings({ ...settings, timestampFormat: 'utc' })
              }
              className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.timestampFormat === 'utc'
                  ? 'border-blue-500 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
              }`}
            >
              UTC ISO-8601
            </button>
            <button
              type="button"
              onClick={() =>
                onUpdateSettings({ ...settings, timestampFormat: 'local' })
              }
              className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
                settings.timestampFormat === 'local'
                  ? 'border-blue-500 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] text-slate-700 dark:text-slate-300 hover:border-slate-400'
              }`}
            >
              Browser Local Time
            </button>
          </div>
        </div>

        {/* Normalized Pattern Template Toggle */}
        <div className="flex items-center justify-between gap-4 border-t border-slate-200 dark:border-slate-800/80 pt-5">
          <div>
            <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Show Normalized Pattern Templates
            </p>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Display extracted structural templates when expanding entries in Log Explorer.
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
              settings.showNormalizedTemplates ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                settings.showNormalizedTemplates ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>

        <div className="flex justify-end border-t border-slate-200 dark:border-slate-800/80 pt-4">
          <button
            type="button"
            onClick={onResetSettings}
            className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-slate-400"
          >
            Reset Defaults
          </button>
        </div>
      </div>

      {/* Security & Storage Info */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-2 shadow-xs dark:shadow-none">
          <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400 text-xs font-semibold">
            <ShieldCheck className="h-4 w-4" />
            Privacy &amp; Security Protections
          </div>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Secret redaction runs automatically on the server before parsing, storage, or Gemini AI analysis. Log lines are isolated inside untrusted data delimiters.
          </p>
          <p className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
            Gemini Integration: {geminiConfigured ? 'Configured on Server' : 'Not Configured (Local Mode)'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-2 shadow-xs dark:shadow-none">
          <div className="flex items-center gap-2 text-blue-600 dark:text-blue-400 text-xs font-semibold">
            <Database className="h-4 w-4" />
            SQLite Persistence
          </div>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Investigations, timeline patterns, and AI chat threads are persisted locally in SQLite so you can reopen past incidents anytime.
          </p>
          <p className="font-mono text-[11px] tabular-nums text-slate-700 dark:text-slate-300">
            Saved Investigations: {savedCount}
          </p>
        </div>
      </div>
    </div>
  );
}
