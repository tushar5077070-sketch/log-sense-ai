# LogSense AI

> "Don't just detect errors. Understand why they happen."

LogSense AI is an intelligent application log analysis and root cause identification platform built with React, TypeScript, Express, SQLite, PDFKit, and the Google Gemini Interactions API.

## Architecture

- **Frontend (`src/`)**: Dark observability workspace with 7 navigation views (Overview, Upload Logs, Log Explorer, Root Cause Analysis, AI Assistant, Investigation History, Reports) and interactive SVG trend charts.
- **Backend (`server.ts` & `server/modules/`)**:
  - `secretRedactor.ts`: Scrubs API keys, Bearer/JWT tokens, and database connection credentials, and isolates untrusted log text against prompt injection.
  - `logParser.ts`: Multi-format parser supporting `.log`, `.txt`, `.csv`, JSON-lines, syslog, and multi-line stack traces.
  - `errorDetector.ts`: Extracts `INFO`, `DEBUG`, `WARNING`, `ERROR`, `CRITICAL`, and `FATAL` counts, service breakdowns, and adaptive time-series buckets.
  - `patternDetector.ts`: Performs TF-IDF cosine similarity clustering, Z-score error spike detection, and pre-failure temporal correlation chaining.
  - `rootCauseEngine.ts` & `aiAnalyzer.ts`: Builds bounded, redacted evidence dossiers and calls Google Gemini (`ai.interactions.create`), with an explicitly labeled Local Rule-Based Analysis fallback when `GEMINI_API_KEY` is unavailable.
  - `database.ts`: Persists investigations and grounded Q&A threads in SQLite (`data/logsense.db`).
  - `reportGenerator.ts`: Generates multi-section PDF investigation reports via PDFKit.

## Running Locally

1. Configure `GEMINI_API_KEY` in your environment (optional—if omitted, LogSense AI operates in Local Rule-Based Analysis Mode).
2. Install dependencies: `npm install`
3. Start development server: `npm run dev` (serves on port `3000`)
4. Run tests: `npm test`
5. Build for production: `npm run build`
