// Route paths shared by the router (app/) and navigation (components/layouts/).
export const paths = {
  dashboard: { path: "/", label: "Tổng quan" },
  projects: { path: "/projects", label: "Dự án" },
  project: { path: "/projects/$projectId", label: "Dự án" },
  scans: { path: "/scans", label: "Lượt quét" },
  scan: { path: "/scans/$scanId", label: "Chi tiết lượt quét" },
  scanCompare: {
    path: "/scans/$scanId/compare/$baselineId",
    label: "So sánh lượt quét",
  },
  findings: { path: "/findings", label: "Cảnh báo" },
  trash: { path: "/trash", label: "Thùng rác" },
  system: { path: "/system", label: "Hệ thống" },
} as const;
