import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts', 'src/hono.ts'],
  format: ['esm'],
  dts: true,
  clean: true,
  external: ['hono'],
  target: 'es2022',
})
