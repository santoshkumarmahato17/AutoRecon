import { Activity, Bell, ChartNoAxesCombined, Database, FileText, GitCompare, Globe2, LayoutDashboard, ListChecks, Network, Server, Table2, Waypoints, Workflow, Wrench } from "lucide-react"

export const navigation = [
  { path: "/", title: "Overview", icon: LayoutDashboard },
  { path: "/hostnames", title: "Hostnames", icon: Globe2 },
  { path: "/observations", title: "HTTP Observations", icon: Server },
  { path: "/audit", title: "Audit", icon: ListChecks },
  { path: "/intelligence", title: "Assessment Intelligence", icon: Activity },
  { path: "/workflow", title: "Workflow", icon: Workflow },
  { path: "/assets", title: "Asset Graph", icon: Network },
  { path: "/analytics", title: "Analytics", icon: ChartNoAxesCombined },
  { path: "/evidence", title: "Evidence Explorer", icon: Table2 },
  { path: "/timeline", title: "Assessment Timeline", icon: Waypoints },
  { path: "/compare", title: "Compare Assessments", icon: GitCompare },
  { path: "/reports", title: "Reports", icon: FileText },
  { path: "/notifications", title: "Notification Center", icon: Bell },
  { path: "/tool-integrations", title: "Tool Integrations", icon: Wrench },
  { path: "/system", title: "System Health", icon: Database },
] as const
