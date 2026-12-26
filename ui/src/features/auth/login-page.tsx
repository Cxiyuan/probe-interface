import { useState } from "react"
import { Navigate, useLocation, useNavigate } from "react-router"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { KeyRoundIcon, ShieldCheckIcon } from "lucide-react"

import { errorMessage } from "@/api/client"
import {
  bootstrap,
  login,
  sessionQueryKey,
  useSessionQuery,
} from "@/api/session"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { safeRedirectPath } from "@/lib/redirect"

type Mode = "login" | "bootstrap"

export function LoginPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const session = useSessionQuery()
  const [mode, setMode] = useState<Mode>("login")
  const [password, setPassword] = useState("")
  const [token, setToken] = useState("")

  // 全局 401 用 `?from=` 记录来源；RequireAuth 仍用 location.state（不改变守卫
  // 进登录页时的 URL）。两条来源都只接受站内路径，非法值一律回概览。
  const from =
    safeRedirectPath(new URLSearchParams(location.search).get("from")) ??
    safeRedirectPath((location.state as { from?: string } | null)?.from) ??
    "/"

  const mutation = useMutation({
    mutationFn: async () => {
      if (mode === "bootstrap") {
        return bootstrap(token.trim(), password)
      }
      return login(password)
    },
    onSuccess: (data) => {
      queryClient.setQueryData(sessionQueryKey, data)
      navigate(from, { replace: true })
    },
  })

  if (session.data?.authenticated) {
    return <Navigate to={from} replace />
  }

  const failure = mutation.error ? errorMessage(mutation.error) : null
  const pending = mutation.isPending

  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-6 bg-muted/30 p-6">
      <div className="flex items-center gap-3">
        <div className="flex size-10 items-center justify-center rounded-xl bg-primary text-primary-foreground">
          <ShieldCheckIcon className="size-5" />
        </div>
        <div>
          <h1 className="text-lg font-semibold">探针管理后台</h1>
          <p className="text-sm text-muted-foreground">
            与 probe 同机部署 · 仅本机访问
          </p>
        </div>
      </div>

      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle>管理员登录</CardTitle>
          <CardDescription>
            使用本机管理员口令进入；会话保存在 HttpOnly Cookie 中。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            className="flex flex-col gap-5"
            onSubmit={(event) => {
              event.preventDefault()
              mutation.mutate()
            }}
          >
            <Tabs
              value={mode}
              onValueChange={(value) => {
                setMode(value as Mode)
                mutation.reset()
              }}
            >
              <TabsList className="w-full">
                <TabsTrigger value="login" className="flex-1">
                  登录
                </TabsTrigger>
                <TabsTrigger value="bootstrap" className="flex-1">
                  首次初始化
                </TabsTrigger>
              </TabsList>
            </Tabs>

            <FieldGroup>
              {mode === "bootstrap" ? (
                <Field>
                  <FieldLabel htmlFor="bootstrap-token">
                    一次性 token
                  </FieldLabel>
                  <Input
                    id="bootstrap-token"
                    value={token}
                    onChange={(event) => setToken(event.target.value)}
                    autoComplete="one-time-code"
                    spellCheck={false}
                    required
                  />
                  <FieldDescription>
                    首次启动时由服务端打印到 stderr（journalctl -u probe-ui）。
                  </FieldDescription>
                </Field>
              ) : null}

              <Field data-invalid={failure ? true : undefined}>
                <FieldLabel htmlFor="password">
                  {mode === "bootstrap" ? "设置新口令" : "口令"}
                </FieldLabel>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  aria-invalid={failure ? true : undefined}
                  autoComplete={
                    mode === "bootstrap" ? "new-password" : "current-password"
                  }
                  autoFocus
                  required
                />
                {failure ? (
                  <FieldError>{failure}</FieldError>
                ) : (
                  <FieldDescription>
                    {mode === "bootstrap"
                      ? "至少 12 位；初始化成功后该 token 立即失效。"
                      : "连续失败会触发限速，稍后再试。"}
                  </FieldDescription>
                )}
              </Field>
            </FieldGroup>

            <Button type="submit" disabled={pending} className="w-full">
              {pending ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <KeyRoundIcon data-icon="inline-start" />
              )}
              {mode === "bootstrap" ? "初始化并登录" : "登录"}
            </Button>
          </form>
        </CardContent>
      </Card>

      <p className="max-w-sm text-center text-xs text-muted-foreground">
        远程访问请使用 SSH 端口转发到 127.0.0.1；后台不监听公网地址。
      </p>
    </div>
  )
}
