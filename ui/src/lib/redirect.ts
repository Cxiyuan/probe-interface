/**
 * 登录成功后的回跳目标来自 URL（全局 401 处理写 `?from=`，守卫写 `location.state`），
 * 必须只接受站内绝对路径：
 *
 * - `https://evil.example` / `//evil.example` 会变成外链跳转；
 * - `/login` 自身会在“已登录”分支里再次 `<Navigate>` 回自己，形成死循环。
 */
export function safeRedirectPath(value: unknown): string | null {
  if (typeof value !== "string") {
    return null
  }
  const path = value.trim()
  if (!path.startsWith("/") || path.startsWith("//")) {
    return null
  }
  // pathname 只取 `?`/`#` 之前的部分；`/login?from=/rules` 也算登录页。
  const pathname = path.split(/[?#]/)[0]
  if (pathname === "" || pathname === "/login") {
    return null
  }
  return path
}
