import { defineConfig } from 'astro/config';

// https://astro.build/config
export default defineConfig({
  // Output static files (default mode)
  output: 'static',

  // Disable dev toolbar
  devToolbar: { enabled: false },

  // Development server config
  server: {
    port: 4321,
    host: true
  },

  // Vite config for API proxy during development
  vite: {
    server: {
      proxy: {
        '/api': {
          // 5001, bukan 5000: port 5000 di macOS dipakai AirPlay Receiver
          target: 'http://localhost:5001',
          changeOrigin: true
        }
      }
    }
  }
});
