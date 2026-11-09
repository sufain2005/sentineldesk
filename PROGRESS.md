# Sentinel Desk — Project Progress & Roadmap

**Sentinel Desk** is a Security Operations Center (SOC) monitoring and incident response web application built with **Next.js (App Router)**, **TypeScript**, **Tailwind CSS**, and **PostgreSQL (via Prisma)**.

---

## 🚦 Roadmap & Implementation Stages

| Stage | Focus Area | Status | Notes |
|---|---|---|---|
| **Stage 1** | Responsive Dashboard, Dark Theme & Events UI | **✅ Completed** | Synthetic demo dataset, loading/empty/error states, responsive layout |
| **Stage 2** | Database Layer (PostgreSQL + Prisma) | ⏳ Next Up | Replace synthetic static arrays with persisted database models & queries |
| **Stage 3** | Authentication & RBAC | 📋 Planned | Admin vs Analyst permissions enforced in middleware and API routes |
| **Stage 4** | Ingestion API & Rate Limiting | 📋 Planned | Authenticated Bearer token ingestion, payload validation, hashed secrets |
| **Stage 5** | Brute-Force Alert Detection Engine | 📋 Planned | Detect 5 failed logins within 5 mins for same account/source; alert grouping |
| **Stage 6** | Incident Management & Audit Log | 📋 Planned | Alert assignment, investigation notes, status transitions, immutable audit trail |
| **Stage 7** | Automated & Boundary Testing | 📋 Planned | Concurrency tests, duplicate event handling, detection window tests |
| **Stage 8** | Production README & Deployment | 📋 Planned | Documentation, environment configuration, setup instructions |

---

## 📦 What Was Built in Stage 1

1. **Next.js 14 App Router Architecture with TypeScript**:
   - Clean modular layout (`src/app/layout.tsx`) with dark-theme styling, navigation, and persistent SOC headers.
   - Global dark-theme configuration using Tailwind CSS (`bg-slate-950`, `border-slate-800`, custom scrollbars).

2. **Operations Dashboard (`/`)**:
   - Metric summary cards (Total Ingested Events, Open Incidents, Critical Incidents, Monitored Sources).
   - Event severity distribution breakdown (Critical, High, Medium, Low, Info) with percentage visualization.
   - Active incident preview and target detection engine rule blueprint.
   - Latest telemetry stream snippet with links to the full events explorer.

3. **Security Events Explorer (`/events`)**:
   - Interactive data table displaying synthetic event logs (UTC timestamp, relative age, event type, severity badge, source, account, IP, and action).
   - Expandable row details revealing formatted synthetic metadata (failure reason, geo-location, user-agent).
   - Multi-field search (by account, IP, event type, source) and severity/source filtering.
   - **Interactive State Switcher**: Demonstration buttons allowing reviewers to preview **Normal Data**, **Loading Skeleton**, **Empty State**, and **Error State**.

4. **Roadmap Previews (`/alerts`, `/sources`)**:
   - Navigation links with clear status labels to prevent 404s and transparently explain Stage 4 (Event Sources & Hashed Keys) and Stage 5/6 (Alert Queue & Triage).

5. **Security & Transparency Compliance**:
   - Prominent environment warning banners (`StatusBanner.tsx`) ensuring sample data is never mistaken for live data.
   - Safe `.env.example` file provided; zero hardcoded credentials or sensitive tokens in the codebase.

---

## 📁 File Structure Created in Stage 1

```
sentineldesk/
├── .env.example             # Safe environment variable template
├── .gitignore                # Excludes node_modules, .next, and secrets
├── next.config.mjs           # Next.js configuration with path aliasing
├── package.json              # Project dependencies & scripts
├── postcss.config.mjs        # PostCSS configuration for Tailwind CSS
├── tailwind.config.ts        # Tailwind dark-theme color tokens & rules
├── tsconfig.json             # TypeScript configuration
├── PROGRESS.md               # Tracking document
└── src/
    ├── app/
    │   ├── globals.css       # Global styles & dark color variables
    │   ├── layout.tsx        # Shell layout with Sidebar and Header
    │   ├── page.tsx          # Main SOC Overview Dashboard
    │   ├── alerts/
    │   │   └── page.tsx      # Incidents Preview (Stage 5/6)
    │   ├── events/
    │   │   └── page.tsx      # Security Events Stream page
    │   └── sources/
    │       └── page.tsx      # Event Sources & Ingestion page (Stage 4)
    ├── components/
    │   ├── EmptyState.tsx    # Empty data state with reset action
    │   ├── ErrorState.tsx    # Service error state with retry action
    │   ├── EventsTable.tsx   # Searchable, filterable event table with state toggles
    │   ├── Header.tsx        # Top navbar with live UTC analyst clock
    │   ├── LoadingSkeleton.tsx # Animated pulse skeletons for table and cards
    │   ├── MetricCard.tsx    # Summary metrics with icons and severity indicators
    │   ├── SeverityBadge.tsx # High-contrast color-coded badges
    │   ├── Sidebar.tsx       # Responsive dark sidebar with mobile drawer support
    │   └── StatusBanner.tsx  # Sample data disclaimer banner
    ├── data/
    │   └── sampleData.ts     # Realistic synthetic events and alerts
    ├── lib/
    │   └── utils.ts          # Class merging and date-formatting utilities
    └── types/
        └── security.ts       # TypeScript models for events, alerts, and summaries
```

---

## 🚀 How to Run and Verify

1. **Install dependencies** (if in a fresh clone):
   ```bash
   npm install
   ```

2. **Start the development server**:
   ```bash
   npm run dev
   ```

3. **Open the application**:
   Visit [http://localhost:3000](http://localhost:3000) in your web browser.

4. **Verify features**:
   - Check the **Dashboard** metrics and severity breakdown.
   - Click **Security Events** in the sidebar (or go to `/events`).
   - Use the search bar to find accounts (e.g. `admin`, `sarah`, `deployer`).
   - Click the interactive state preview buttons (**Loading State**, **Empty State**, **Error State**, **Normal Data**) to see how each state renders gracefully.
   - Click any event row to expand and inspect its synthetic metadata.

---

## 🎯 Next Step: Stage 2 (Database Layer)

Stage 2 will replace the in-memory sample dataset with PostgreSQL and Prisma:
1. Initialize Prisma schema with models:
   - `Event` (timestamp, eventType, eventSource, account, sourceIp, severity, action, metadata)
   - `EventSource` (name, type, apiKeyHash, status)
   - `Alert` (title, description, severity, status, account, detectionRule)
2. Create seed scripts with synthetic data to populate local PostgreSQL.
3. Replace `SAMPLE_EVENTS` in the frontend with Prisma database queries.
