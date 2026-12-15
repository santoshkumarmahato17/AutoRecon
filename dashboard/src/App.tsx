import { lazy, Suspense, useEffect, useState } from "react"
import { Link, Navigate, useLocation, useSearchParams } from "react-router-dom"
import { AppSidebar } from "./components/AppSidebar"
import { EmptyState } from "./components/EmptyState"
import { ErrorState } from "./components/ErrorState"
import { LoadingSkeleton } from "./components/LoadingSkeleton"
import { Modal } from "./components/Modal"
import { PageContainer } from "./components/PageContainer"
import { Topbar } from "./components/Topbar"
import { useMediaQuery } from "./hooks/useMediaQuery"
import { useOverviewData } from "./hooks/useOverviewData"
import { useReadOnlyQuery } from "./hooks/useReadOnlyQuery"
import { navigation } from "./layouts/navigation"
import { Audit } from "./pages/Audit"
import { Hostnames } from "./pages/Hostnames"
import { EvidenceExplorer } from "./pages/IntelligenceAssets"
import { AssetGraph } from "./pages/AssetGraph"
import { evidenceKinds } from "./services/intelligenceEvidence"
import { Observations } from "./pages/Observations"
import { Overview } from "./pages/Overview"
import { dashboardClient } from "./services/client"
import type { AssessmentSummary } from "./services/contracts"

const HealthPage = lazy(() => import("./pages/Intelligence").then(({ HealthPage }) => ({ default: HealthPage })))
const IntelligencePage = lazy(() => import("./pages/Intelligence").then(({ IntelligencePage }) => ({ default: IntelligencePage })))
const AdvancedAnalytics = lazy(() => import("./pages/AdvancedAnalytics").then(({ AdvancedAnalytics }) => ({ default: AdvancedAnalytics })))
const HistoricalComparison = lazy(() => import("./pages/HistoricalComparison").then(({ HistoricalComparison }) => ({ default: HistoricalComparison })))
const ReportBuilder = lazy(() => import("./pages/ReportBuilder").then(({ ReportBuilder }) => ({ default: ReportBuilder })))
const NotificationCenter = lazy(() => import("./pages/NotificationCenter").then(({ NotificationCenter }) => ({ default: NotificationCenter })))
const ToolIntegrations = lazy(() => import("./pages/ToolIntegrations").then(({ ToolIntegrations }) => ({ default: ToolIntegrations })))

const intelligenceViews = {
  "/intelligence": "overview", "/workflow": "workflow", "/analytics": "analytics",
  "/timeline": "timeline", "/compare": "comparison",
} as const

function intelligenceView(path: string) {
  return path in intelligenceViews ? intelligenceViews[path as keyof typeof intelligenceViews] : undefined
}

function assessmentOption(assessment: AssessmentSummary) {
  return {
    id: assessment.assessment_id,
    name: `Assessment ${assessment.assessment_id.slice(0, 8)} · rev ${assessment.revision}`,
    revision: assessment.revision,
  }
}

export function App() {
  const location = useLocation()
  const [parameters, setParameters] = useSearchParams()
  const page = navigation.find(({ path }) => path === location.pathname)
  const showOverview = location.pathname === "/"
  const showHostnames = location.pathname === "/hostnames"
  const showObservations = location.pathname === "/observations"
  const showAudit = location.pathname === "/audit"
  const showSystem = location.pathname === "/system"
  const showNotifications = location.pathname === "/notifications"
  const showTools = location.pathname === "/tool-integrations"
  const selectedView = intelligenceView(location.pathname)
  const selectedAssessmentId = parameters.get("overviewAssessment")?.toLowerCase()
  const initialBatch = parameters.get("intelBatch") ?? undefined
  const initialRecord = parameters.get("intelRecord") ?? undefined
  const initialEvidence = initialRecord ? {
    record: initialRecord, kind: evidenceKinds.find((kind) => kind === parameters.get("intelKind")),
    q: parameters.get("intelHost") ?? undefined, source: parameters.get("intelSource") ?? undefined,
  } : undefined
  const [listVersion, setListVersion] = useState(0)
  const [evidenceVersion, setEvidenceVersion] = useState(0)
  const list = useReadOnlyQuery(dashboardClient.assessments, Boolean(page), listVersion)
  const selected = list.status === "ready" ? list.data.find((item) => item.assessment_id === selectedAssessmentId) : undefined
  const { overview, days, setDays, retryOverview } = useOverviewData(showOverview || showObservations ? selected : undefined)
  const options = list.status === "ready" ? list.data.map(assessmentOption) : []
  const wide = useMediaQuery("(min-width: 1280px)")
  const desktop = useMediaQuery("(min-width: 768px)")
  const [collapsePreference, setCollapsePreference] = useState<boolean>()
  const collapsed = collapsePreference ?? !wide
  const [menuOpen, setMenuOpen] = useState(false)
  useEffect(() => {
    if (desktop) setMenuOpen(false)
  }, [desktop])

  if (!page) return <Navigate to={{ pathname: "/", search: location.search }} replace />

  function selectAssessment(next: string) {
    const nextParameters = new URLSearchParams(parameters)
    if (next) nextParameters.set("overviewAssessment", next)
    else nextParameters.delete("overviewAssessment")
    for (const name of ["intelBatch", "intelRecord", "intelHost", "intelKind", "intelSource"]) nextParameters.delete(name)
    setParameters(nextParameters)
  }

  function refresh() {
    if (showSystem || showNotifications || showTools || (!showOverview && selected)) {
      setEvidenceVersion((version) => version + 1)
      if (showObservations) retryOverview()
    } else refreshAssessments()
  }

  function refreshAssessments() {
    setListVersion((version) => version + 1)
  }

  function renderPage() {
    if (showSystem) return <HealthPage refreshVersion={evidenceVersion} />
    if (showTools) return <ToolIntegrations refreshVersion={evidenceVersion} search={location.search} />
    if (showNotifications) return <NotificationCenter key={selectedAssessmentId ?? "all"}
      assessmentId={selectedAssessmentId} assessments={list.status === "ready" ? list.data : []} refreshVersion={evidenceVersion} />
    if (list.status === "loading") return <LoadingSkeleton label="Loading local assessments…" />
    if (list.status === "error") return <ErrorState title="Could not load assessments" description={list.message} onRetry={refreshAssessments} actionLabel="Retry" />
    if (options.length === 0) return <EmptyState title="No assessments available" description="The local database has no assessment records to display." />
    if (!selectedAssessmentId) return <EmptyState title="Select an assessment" description="Choose an assessment from the local database to view its evidence." />
    if (!selected) return <ErrorState title="Assessment unavailable" description="Choose an available assessment from the selector, or reload the assessment list." onRetry={refreshAssessments} actionLabel="Retry" />
    const assessmentKey = `${selected.assessment_id}:${selected.scope_id}:${selected.revision}`
    if (showHostnames) return <Hostnames key={assessmentKey} assessment={selected} refreshVersion={evidenceVersion} />
    if (showObservations) return <Observations key={assessmentKey} assessment={selected} refreshVersion={evidenceVersion}
      summary={overview} days={days} retrySummary={retryOverview} />
    if (showAudit) return <Audit key={`${assessmentKey}:${location.key}`} assessment={selected} refreshVersion={evidenceVersion} />
    if (location.pathname === "/reports" && list.status === "ready") return <ReportBuilder key={assessmentKey} assessment={selected}
      assessments={list.data} refreshVersion={evidenceVersion} />
    if (location.pathname === "/assets" && list.status === "ready") return <AssetGraph key={assessmentKey} assessment={selected} refreshVersion={evidenceVersion} assessments={list.data} />
    if (location.pathname === "/evidence") return <EvidenceExplorer key={`${assessmentKey}:${initialBatch ?? ""}:${initialRecord ?? ""}`} assessment={selected}
      refreshVersion={evidenceVersion} initialBatch={initialBatch} initialEvidence={initialEvidence} />
    if ((selectedView === "analytics" || selectedView === "comparison") && list.status === "ready") {
      const isAnalytics = selectedView === "analytics"
      const mode = isAnalytics ? "advanced" : "historical"
      const advanced = parameters.get(selectedView) === mode
      const next = new URLSearchParams(parameters)
      if (advanced) next.delete(selectedView)
      else next.set(selectedView, mode)
      const title = advanced ? (isAnalytics ? "Basic analytics" : "Basic comparison")
        : (isAnalytics ? "Open advanced analytics" : "Open historical comparison")
      const content = advanced
        ? (isAnalytics ? <AdvancedAnalytics key={assessmentKey} assessment={selected} assessments={list.data} refreshVersion={evidenceVersion} />
          : <HistoricalComparison key={assessmentKey} assessment={selected} assessments={list.data} refreshVersion={evidenceVersion} />)
        : <IntelligencePage key={`${assessmentKey}:${selectedView}`} assessment={selected}
          assessments={list.data} refreshVersion={evidenceVersion} view={selectedView} />
      return <div className="intelligence">
        <Link className="control-button analysis-launch" to={{ pathname: location.pathname, search: next.toString() }}>{title}</Link>
        {content}
      </div>
    }
    if (selectedView && list.status === "ready") return <IntelligencePage key={`${assessmentKey}:${selectedView}`} assessment={selected}
      assessments={list.data} refreshVersion={evidenceVersion} view={selectedView} />
    if (overview.status === "error") return <ErrorState title="Could not load assessment overview" description={overview.message} onRetry={retryOverview} actionLabel="Retry" />
    if (overview.status === "ready") return <Overview data={overview.data} days={days} onDaysChange={setDays} />
    return <LoadingSkeleton label="Loading assessment overview…" />
  }

  return <div className={`dashboard-shell${collapsed ? " shell-collapsed" : ""}`}>
    <a className="skip-link" href="#dashboard-content">Skip to dashboard content</a>
    <div className="desktop-sidebar">
      <AppSidebar collapsed={collapsed} search={location.search} onToggle={() => setCollapsePreference(!collapsed)} databaseState={list.status} />
    </div>
    {menuOpen && !desktop && <Modal label="Dashboard menu" className="mobile-nav-dialog" onClose={() => setMenuOpen(false)}>
      <AppSidebar mobile search={location.search} onToggle={() => setMenuOpen(false)} onNavigate={() => setMenuOpen(false)} databaseState={list.status} />
    </Modal>}
    <div className="workspace">
      <Topbar title={page.title}
        assessment={selected && assessmentOption(selected)}
        options={options}
        onAssessmentChange={selectAssessment} onOpenMenu={() => setMenuOpen(true)}
        refreshing={list.status === "loading" || overview.status === "loading"}
        onRefresh={refresh}
        refreshLabel={`Refresh ${showObservations ? "observations" : page.title.toLowerCase()}`} />
      <PageContainer>
        <Suspense fallback={<LoadingSkeleton label="Loading dashboard view…" />}>
          {renderPage()}
        </Suspense>
      </PageContainer>
    </div>
  </div>
}
