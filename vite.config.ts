import { defineConfig } from 'vite'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  // The Python runner of the Challenge needs modern JavaScript.
  build: { target: 'es2022' },
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'hqc-timing-break-python-kit.zip', prefix: 'hqc-timing-break-python-kit' }),
  ],
  base: '/crypto-lab-hqc-timing-break/',
})
