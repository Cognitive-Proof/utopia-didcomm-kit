import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

const at = (path: string) => fileURLToPath(new URL(path, import.meta.url))
export default defineConfig({
  // The packages' sources, not their builds
  resolve: {
    alias: [
      { find: /^@cognitive-proof\/didcomm-kit$/, replacement: at('packages/didcomm-kit/src/index.ts') },
      { find: /^@cognitive-proof\/didcomm-kit\/internal$/, replacement: at('packages/didcomm-kit/src/internal.ts') },
      { find: /^@cognitive-proof\/didcomm-test-wallet$/, replacement: at('packages/didcomm-test-wallet/src/index.ts') },
    ],
  },
  test: { testTimeout: 60_000, hookTimeout: 60_000, include: ['packages/*/test/**/*.test.ts'] },
})
