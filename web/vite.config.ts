import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1200,
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:9443',
      '/sub': 'http://127.0.0.1:9443',
      '/ws': { target: 'ws://127.0.0.1:9443', ws: true },
    },
  },
})
