export function DashboardSkeleton() {
  return (
    <div
      className="space-y-5 animate-pulse"
      aria-busy="true"
      aria-label="Loading observability workspace"
    >
      <div className="space-y-2">
        <div className="h-6 w-52 rounded bg-neutral-200 dark:bg-[#1c212c]" />
        <div className="h-3.5 w-80 max-w-full rounded bg-neutral-200 dark:bg-[#161a23]" />
      </div>

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div
            key={i}
            className="h-24 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3"
          >
            <div className="h-3 w-24 rounded bg-neutral-200 dark:bg-[#1c212c]" />
            <div className="h-7 w-16 rounded bg-neutral-200 dark:bg-[#1c212c]" />
            <div className="h-2.5 w-28 rounded bg-neutral-200 dark:bg-[#161a23]" />
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="xl:col-span-2 h-80 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-5 space-y-4">
          <div className="h-4 w-36 rounded bg-neutral-200 dark:bg-[#1c212c]" />
          <div className="h-56 rounded bg-neutral-100 dark:bg-[#0a0c10]" />
        </div>
        <div className="h-80 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-5 space-y-4">
          <div className="h-4 w-40 rounded bg-neutral-200 dark:bg-[#1c212c]" />
          <div className="space-y-3 pt-2">
            {[0, 1, 2, 3, 4].map((i) => (
              <div key={i} className="h-5 rounded bg-neutral-100 dark:bg-[#161a23]" />
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {[0, 1].map((i) => (
          <div
            key={i}
            className="h-56 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-5 space-y-3"
          >
            <div className="h-4 w-44 rounded bg-neutral-200 dark:bg-[#1c212c]" />
            {[0, 1, 2, 3].map((row) => (
              <div key={row} className="h-7 rounded bg-neutral-100 dark:bg-[#161a23]" />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
