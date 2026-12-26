import { useEffect } from "react"
import { useLocation, useNavigate } from "react-router"
import { useQueryClient } from "@tanstack/react-query"

import { setCsrfToken, setUnauthorizedHandler } from "@/api/client"
import { sessionQueryKey } from "@/api/session"

/**
 * 全局 401 处理必须挂在 Router 内（需要 `useNavigate`），且只挂一次，所以做成
 * `<BrowserRouter>` 下的桥组件，而不是在每个页面里重复注册。
 *
 * 401 时要做的三件事：
 * 1. 清掉内存里的 CSRF token（失效的 token 继续带着只会换来 403）；
 * 2. 丢掉 session 查询缓存，避免 `RequireAuth` 拿着“已登录”的旧数据继续放行；
 * 3. 带 `?from=` 回登录页，登录成功后回到原页面。
 *
 * 登录页自身不跳（已经在那里了，再跳就是循环）；登录/初始化端点的 401 在
 * `api/client` 里豁免（那是凭据错误，由表单就地展示）。
 */
export function UnauthorizedBridge() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const location = useLocation()

  useEffect(() => {
    // location 进依赖：处理器里读到的永远是最新位置，同时避免在 render 里写 ref。
    // 每次导航重新注册会重置“已通知”标记，但此时 401 已被处理，不会重复跳转。
    setUnauthorizedHandler(() => {
      setCsrfToken(null)
      queryClient.removeQueries({ queryKey: sessionQueryKey })
      if (location.pathname === "/login") {
        return
      }
      const from = `${location.pathname}${location.search}`
      navigate(`/login?from=${encodeURIComponent(from)}`, { replace: true })
    })
    return () => setUnauthorizedHandler(null)
  }, [location, navigate, queryClient])

  return null
}
