import { defineWorkersConfig } from '@cloudflare/vitest-pool-workers/config'

export default defineWorkersConfig({
  test: {
    poolOptions: {
      workers: {
        miniflare: {
          compatibilityDate: '2025-09-06',
          d1Databases: ['DB'],
          kvNamespaces: ['KV'],
        },
      },
    },
  },
})
