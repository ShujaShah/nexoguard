import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  platform: 'node',
  external: ['geoip-lite', 'ua-parser-js'],
  dts: false,
  splitting: false,
  sourcemap: true,
  clean: true,
});