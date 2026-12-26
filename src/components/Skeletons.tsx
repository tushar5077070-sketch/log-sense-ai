export function DashboardSkeleton() {
  return (
    <div className="space-y-5 animate-pulse" aria-busy="true" aria-label="Loading investigation workspace">
      <div className="h-24 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-5 space-y-2.5">
        <div className="h-3 w-48 rounded bg-neutral-200 dark:bg-[#222732]" />
        <div className="h-5 w-2/3 rounded bg-neutral-200 dark:bg-[#222732]" />
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        {[0, 1, 2, 3, 4].map((i) => (
          <div
            key={i}
            className="h-20 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-3.5 space-y-2.5"
          >
            <div className="h-3 w-20 rounded bg-neutral-200 dark:bg-[#222732]" />
            <div className="h-6 w-12 rounded bg-neutral-200 dark:bg-[#222732]" />
          </div>
        ))}
      </div>

      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] overflow-hidden">
        <div className="h-12 border-b border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#1b1f27]" />
        <div className="divide-y divide-neutral-200 dark:divide-[#222732]">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="flex items-center gap-4 px-4 py-3.5">
              <div className="h-3 w-16 rounded bg-neutral-200 dark:bg-[#222732]" />
              <div className="h-3 w-24 rounded bg-neutral-200 dark:bg-[#222732]" />
              <div className="h-3 flex-1 rounded bg-neutral-200 dark:bg-[#222732]" />
              <div className="h-3 w-12 rounded bg-neutral-200 dark:bg-[#222732]" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
