import { describe, expect, it } from "vitest"

import { safeRedirectPath } from "@/lib/redirect"

describe("safeRedirectPath", () => {
  it("接受站内绝对路径（含查询串）", () => {
    expect(safeRedirectPath("/")).toBe("/")
    expect(safeRedirectPath("/rules?limit=10")).toBe("/rules?limit=10")
    expect(safeRedirectPath("/config")).toBe("/config")
  })

  it("拒绝外链与协议相对路径", () => {
    expect(safeRedirectPath("https://evil.example/login")).toBeNull()
    expect(safeRedirectPath("//evil.example/login")).toBeNull()
    expect(safeRedirectPath("javascript:alert(1)")).toBeNull()
    expect(safeRedirectPath("rules")).toBeNull()
  })

  it("拒绝回到登录页自身（会形成登录成功后的重定向循环）", () => {
    expect(safeRedirectPath("/login")).toBeNull()
    expect(safeRedirectPath("/login?from=%2Frules")).toBeNull()
  })

  it("非字符串/空值返回 null", () => {
    expect(safeRedirectPath(null)).toBeNull()
    expect(safeRedirectPath(undefined)).toBeNull()
    expect(safeRedirectPath(42)).toBeNull()
    expect(safeRedirectPath("")).toBeNull()
  })
})
