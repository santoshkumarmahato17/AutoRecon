import react from "@vitejs/plugin-react"
import tailwindcss from "@tailwindcss/vite"
import { loadEnv } from "vite"
import { defineConfig } from "vitest/config"
import { localApiOrigin } from "./src/services/apiAddress"

export default defineConfig(({ mode }) => {
  const origin = localApiOrigin(loadEnv(mode, process.cwd()).VITE_API_BASE_URL) ?? "'none'"
  const contentPolicy = [
    "default-src 'none'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data:",
    `connect-src ${origin}`, "base-uri 'none'", "form-action 'none'",
  ].join("; ")
  return {
    plugins: [react(), tailwindcss(), {
      name: "autorecon-local-content-policy",
      apply: "build",
      transformIndexHtml: () => [{
        tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: contentPolicy }, injectTo: "head-prepend",
      }],
    }],
    server: { host: "127.0.0.1", port: 4172, strictPort: true, cors: false },
    preview: {
      host: "127.0.0.1", port: 4173, strictPort: true, cors: false,
      headers: { "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" },
    },
    test: {
      environment: "jsdom",
      include: ["src/**/*.test.{ts,tsx}"],
      setupFiles: ["src/test/setup.ts"],
      testTimeout: 15000,
      maxWorkers: 1,
      fileParallelism: false,
    },
  }
})
