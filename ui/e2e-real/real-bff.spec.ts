import { expect, test } from "@playwright/test"
import type { Page, Response } from "@playwright/test"

// 真实 BFF 覆盖：真实口令登录（HttpOnly Cookie + CSRF）、概览离线态、
// 配置写能力在无 helper 时于能力矩阵里关闭（编辑器只读/按钮禁用）、apply 直接被
// BFF 回 503、登出后会话失效。
// 全程不装 MSW、不 mock fetch —— 断言的是 BFF 的 Cookie/CSRF/能力矩阵/错误封套契约。

// 口令与 .github/workflows/ui.yml 的 MANGER_ADMIN_PASSWORD 同源；
// 本地跑时也复用同一个默认值，避免出现「CI 能过、本地口令不同」的分叉。
const ADMIN_PASSWORD =
  process.env.MANGER_ADMIN_PASSWORD ?? "ci-admin-password-2026"
const SESSION_COOKIE = "probe_ui_session"
const API = "/api/ui/v1"

/** 真实登录：口令 → 会话 Cookie + csrf_token。返回登录响应供调用方断言。 */
async function login(page: Page): Promise<Response> {
  await page.goto("/login")
  await expect(page.getByText("管理员登录", { exact: true })).toBeVisible()
  await page.getByLabel("口令", { exact: true }).fill(ADMIN_PASSWORD)
  const loginResponse = page.waitForResponse((item) =>
    item.url().endsWith(`${API}/auth/login`)
  )
  await page.getByRole("button", { name: "登录" }).click()
  const response = await loginResponse
  expect(response.status()).toBe(200)
  // 登录成功后守卫放行，直接落到概览。
  await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()
  return response
}

/** 每个闭环各存一张全页截图，失败时连同 report 一起作为 artifact 上传。 */
async function captureScreen(page: Page, name: string): Promise<void> {
  await page.screenshot({
    path: `test-results-real/screens/${name}.png`,
    fullPage: true,
  })
}

test.describe("真实 BFF（无 probe / 无 helper）", () => {
  test("登录拿到 HttpOnly Cookie 与 CSRF，概览在 probe 不可达时展示离线态", async ({
    page,
  }) => {
    const loginResponse = await login(page)
    // SPA 就是 BFF（MANGER_UI_DIR=ui/dist）自己发的，不是 mock 的 dev server。
    await expect(page).toHaveURL(/^http:\/\/127\.0\.0\.1:8080\/$/)
    const session = await loginResponse.json()
    expect(session.authenticated).toBe(true)
    expect(typeof session.csrf_token).toBe("string")
    expect(session.csrf_token.length).toBeGreaterThanOrEqual(16)

    // 会话落在 HttpOnly + SameSite=Strict 的 Cookie 里，JS 拿不到明文。
    const cookie = (await page.context().cookies()).find(
      (item) => item.name === SESSION_COOKIE
    )
    expect(cookie).toBeDefined()
    expect(cookie?.httpOnly).toBe(true)
    expect(cookie?.sameSite).toBe("Strict")

    // probe 没起：概览仍然 200，用 Alert + 徽标表达离线态（不是 5xx 空白页）。
    await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()
    const offline = page
      .getByRole("alert")
      .filter({ hasText: "探针 API 不可达" })
    await expect(offline).toBeVisible()
    await expect(offline.getByText(/probe_unreachable/)).toBeVisible()
    await expect(page.getByText("探针不可达", { exact: true })).toBeVisible()
    // 离线时结构保留：四张统计卡照常渲染，只是数值降级（data-stat 标记区分
    // 模块卡里同名的“抓包”文案）。
    for (const label of ["抓包", "命中规则", "送入引擎", "引擎发送"]) {
      await expect(page.locator(`[data-stat="${label}"]`)).toBeVisible()
    }

    await captureScreen(page, "real-01-overview-offline")
  })

  test("无 helper 时配置写能力在能力矩阵里关闭：编辑器只读、按钮禁用，apply 仍回 503", async ({
    page,
  }) => {
    const loginResponse = await login(page)
    const session = await loginResponse.json()

    // W31 之后 edit_config/apply_config/restart_probe 由 MANGER_HELPER_SOCKET 是否
    // 真挂着 socket 决定；CI 里没有 helper → available=false。能力矩阵是唯一事实来源，
    // 所以这里先取它，再断言 UI 是否与之一致（而不是把某个枚举值写死）。
    const settingsResponse = await page.request.get(`${API}/settings`)
    expect(settingsResponse.status()).toBe(200)
    const capabilities = (await settingsResponse.json()).capabilities as {
      id: string
      available: boolean
      requires: string | null
    }[]
    const capability = (id: string) =>
      capabilities.find((item) => item.id === id)
    const editConfig = capability("edit_config")
    const applyConfig = capability("apply_config")
    expect(editConfig).toBeDefined()
    expect(applyConfig).toBeDefined()
    // 没有 helper 时两项必须一起关闭（同一个 socket 依赖）。
    expect(applyConfig?.available).toBe(editConfig?.available)

    // 等 /config 与 /config/draft 都落定再断言：没有 probe（/config → 502）、
    // 也没有草稿（/config/draft → 404），编辑器初始为空。
    await Promise.all([
      page.waitForResponse(
        (item) =>
          item.url().endsWith(`${API}/config`) &&
          item.request().method() === "GET"
      ),
      page.waitForResponse(
        (item) =>
          item.url().endsWith(`${API}/config/draft`) &&
          item.request().method() === "GET"
      ),
      page.goto("/config"),
    ])
    await expect(page.getByRole("heading", { name: "配置" })).toBeVisible()

    const editor = page.getByLabel("配置草稿 JSON")
    await expect(editor).toBeVisible()
    const saveDraft = page.getByRole("button", { name: "保存草稿" })
    const validate = page.getByRole("button", { name: "校验" })
    const apply = page.getByRole("button", { name: "应用" })
    const restart = page.getByRole("button", { name: "重启探针" })

    // 每次尝试都换正文：真实 BFF 的草稿是持久化在 SQLite 的，CI 重试时库里
    // 可能已经有上一轮的草稿，内容必须变才能证明这次真的写进去了。
    const nonce = `draft-${Date.now()}`
    const content = JSON.stringify(
      {
        capture: { interface: "eth1", snaplen: 131072 },
        e2e_real_bff: nonce,
      },
      null,
      2
    )

    if (editConfig?.available === true) {
      // W31 未合并时的旧 BFF（恒为 true）：编辑器真可写，填完内容保存可用。
      await expect(editor).toBeEditable()
      await editor.fill(content)
      await expect(editor).toHaveValue(content)
      await expect(saveDraft).toBeEnabled()
      await expect(page.getByText("部分配置能力未开放")).toHaveCount(0)
    } else {
      // 没有 helper：编辑器只读，写/校验/应用/重启全部禁用，页面给出依赖说明。
      await expect(editor).not.toBeEditable()
      await expect(saveDraft).toBeDisabled()
      await expect(validate).toBeDisabled()
      await expect(apply).toBeDisabled()
      await expect(restart).toBeDisabled()
      await expect(page.getByText("部分配置能力未开放")).toBeVisible()
      await expect(
        page.getByText(/编辑探针配置：依赖 .*helper socket/)
      ).toBeVisible()
      await expect(
        page.getByText(/重启探针：依赖 .*helper socket/)
      ).toBeVisible()
    }
    await captureScreen(page, "real-02-config-capability-gated")

    // 能力矩阵只是 UI 门槛：真正的写路径仍然在 BFF。绕过 UI 直接写草稿
    // （PUT /config/draft 不经过 helper），再用它的 revision 直接 apply。
    const saved = await page.request.put(`${API}/config/draft`, {
      headers: { "X-CSRF-Token": session.csrf_token },
      data: { content },
    })
    expect(saved.status()).toBe(200)
    // BFF 会把正文规范成 json.dumps(indent=2)，内容必须还是刚写的那份。
    const draft = await saved.json()
    expect(draft.content).toContain(nonce)
    expect(draft.revision).toMatch(/^[0-9a-f]{64}$/)

    // 没有 root helper：apply 的真实返回是 503 helper_unavailable（错误封套不变）。
    const applied = await page.request.post(`${API}/config/apply`, {
      headers: { "X-CSRF-Token": session.csrf_token },
      data: { revision: draft.revision, restart: false },
    })
    expect(applied.status()).toBe(503)
    const failure = await applied.json()
    expect(failure.error.code).toBe("helper_unavailable")
    expect(failure.error.message).toContain(
      "privileged helper is not available"
    )
    await captureScreen(page, "real-03-config-apply-503")
  })

  test("写接口缺 CSRF token 时被真实 BFF 拒绝（403 csrf_invalid）", async ({
    page,
  }) => {
    await login(page)

    // 同一个浏览器上下文带着会话 Cookie，但故意不带 X-CSRF-Token。
    const response = await page.request.put(`${API}/config/draft`, {
      data: { content: JSON.stringify({ capture: { interface: "eth1" } }) },
    })
    expect(response.status()).toBe(403)
    const failure = await response.json()
    expect(failure.error.code).toBe("csrf_invalid")
  })

  test("登出后会话失效，直接访问受保护路由回到登录页", async ({ page }) => {
    await login(page)

    const logoutResponse = page.waitForResponse(
      (response) =>
        response.url().endsWith(`${API}/auth/logout`) &&
        response.request().method() === "POST"
    )
    await page.getByRole("button", { name: "退出登录" }).click()
    expect((await logoutResponse).status()).toBe(200)
    await expect(page).toHaveURL(/\/login$/)
    await expect(page.getByText("管理员登录", { exact: true })).toBeVisible()

    // 服务端删了会话行、响应清了 Cookie：浏览器里不该再留下会话 Cookie。
    const cookies = await page.context().cookies()
    expect(cookies.find((item) => item.name === SESSION_COOKIE)).toBeUndefined()

    // 会话真的失效：重新访问受保护路由被守卫送回登录页，概览不渲染。
    await page.goto("/")
    await expect(page).toHaveURL(/\/login$/)
    await expect(page.getByRole("heading", { name: "概览" })).toHaveCount(0)
  })

  test("审计页展示真实登录留痕；设置页版本卡在无 probe/helper 时降级", async ({
    page,
  }) => {
    await login(page)

    // 登录本身是已登记的写操作（auth.login），审计页应能看到。
    await page.goto("/audit")
    await expect(page.getByRole("heading", { name: "审计" })).toBeVisible()
    await expect(
      page.locator("tbody").getByText("auth.login").first()
    ).toBeVisible()
    await captureScreen(page, "real-04-audit")

    // 没有 probe、没有 helper：/version 仍 200，版本卡降级而不是整页报错。
    await page.goto("/settings")
    await expect(page.getByText("组件版本", { exact: true })).toBeVisible()
    await expect(page.getByText("部分组件不可用，已降级展示")).toBeVisible()
    await expect(page.getByText(/probe_unreachable/)).toBeVisible()
    await expect(page.getByText(/helper_unavailable/)).toBeVisible()
    await captureScreen(page, "real-05-settings-version")
  })
})
