import { BrowserRouter, Link, Route, Routes } from "react-router"

import { AppShell } from "@/components/app-shell"
import { RequireAuth } from "@/components/require-auth"
import { UnauthorizedBridge } from "@/components/unauthorized-bridge"
import { Button } from "@/components/ui/button"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { LoginPage } from "@/features/auth/login-page"
import { AuditPage } from "@/features/audit/audit-page"
import { ConfigPage } from "@/features/config/config-page"
import { LogsPage } from "@/features/logs/logs-page"
import { OverviewPage } from "@/features/overview/overview-page"
import { RulesPage } from "@/features/rules/rules-page"
import { SettingsPage } from "@/features/settings/settings-page"

function NotFoundPage() {
  return (
    <Empty className="min-h-[60vh] border">
      <EmptyHeader>
        <EmptyTitle>页面不存在</EmptyTitle>
        <EmptyDescription>检查地址或返回概览。</EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <Button variant="outline" render={<Link to="/" />} nativeButton={false}>
          返回概览
        </Button>
      </EmptyContent>
    </Empty>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      {/* 401 全局处理：必须在 Router 内注册，才能拿到 navigate。 */}
      <UnauthorizedBridge />
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          element={
            <RequireAuth>
              <AppShell />
            </RequireAuth>
          }
        >
          <Route index element={<OverviewPage />} />
          <Route path="config" element={<ConfigPage />} />
          <Route path="rules" element={<RulesPage />} />
          <Route path="logs" element={<LogsPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </BrowserRouter>
  )
}
